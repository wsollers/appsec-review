"""Protected, bounded dossiers: accepted evidence in, renderer-neutral documents out.

Only explicitly selected fields cross this boundary. Inference recordings, prompts and arbitrary
producer dictionaries are never copied. Literal redaction is deliberately conservative; the
accepted upstream artifacts retain their original bytes for authorized investigation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import difflib
import hashlib
import re
from typing import Any, Mapping, Sequence

from appsec_review.jobs.completion_contracts import (
    DOSSIER_SCHEMA, DossierKind, FindingBinding, nonexecution_assurance, verify_nonexecution_assurance,
)
from appsec_review.retrieval.graph import ALT_PATH_SHARD
from appsec_review.review.models import IntegrityError
from appsec_review.review.decision_audit.contracts import (
    MAX_EXPLANATION, DecisionRecord, Stage, VerificationRecord,
)
from appsec_review.review.decision_audit.reader import AcceptedAudit
from appsec_review.review.secret_redaction import (
    assignments_safe_prose_token,
    redact_arguments_for_people,
    redact_prose_for_people,
    redact_source_for_people,
)
from appsec_review.storage import canonical_json
from .digest import bullets, code, field, table
from .dimensions import DIMENSIONS, dimension_of_package, owasp_of_cwe_or_domain
from .code_flow import build_dossier_flow_diagram
from .model import Box, Code, Document, Fields, Heading, Para, Stat, Stats, Truncation
from .technical_evidence import attack_path, citations, cited_path_rows
from .text import bound, bound_lines, clean
from .tokens import BoxKind, Limits, VERDICT_COLOR

RENDERER = "appsec-review/dossier-renderer/1"
RISK_DIMENSIONS = ("technical_severity", "exploitability_confidence", "environmental_business_impact",
                   "remediation_priority")
POC_STATUSES = frozenset({"compile_verified", "compile_failed", "artifact_generated", "policy_denied",
                          "insufficient_evidence", "not_applicable", "unsafe_to_attempt"})
NOTICES = (
    "Protected developer artifact. Not a public report; source excerpts and generated functions are inert data.",
    "Compile-only assurance: nothing is linked, loaded or executed. Runtime verification was not performed.",
    "A confirmed finding is not automatically reproduced; a build-checked proposal is not a resolved finding.",
)
_DIM_BY_KEY = {dim.key: dim for dim in DIMENSIONS}


@dataclass(frozen=True, slots=True)
class DossierLimits:
    text_chars: int = 1800
    code_lines: int = 40
    code_chars: int = 4000
    evidence_rows: int = 24
    source_excerpts: int = 4

    def __post_init__(self) -> None:
        for key, value in asdict(self).items():
            if type(value) is not int or value < 1:
                raise ValueError(f"dossier limit {key} must be positive")


_SECRET_CWES = frozenset({"CWE-798", "CWE-259", "CWE-321", "CWE-320", "CWE-522"})


def _is_secret_finding(finding: Mapping[str, Any], claim: Mapping[str, Any] | None) -> bool:
    for doc in (finding, claim or {}):
        cwe = str(doc.get("cwe") or doc.get("weakness_cwe") or doc.get("cwe_id") or "").upper()
        if cwe in _SECRET_CWES:
            return True
        for tag in (doc.get("cwes") or ()):
            if str(tag).upper() in _SECRET_CWES:
                return True
        family = str(doc.get("family") or doc.get("category") or doc.get("rule_family")
                     or doc.get("lane") or "").lower()
        if "secret" in family or "credential" in family or "hardcoded_key" in family:
            return True
        title = str(doc.get("title") or doc.get("label") or "").lower()
        if any(word in title for word in ("hardcoded secret", "hardcoded credential", "embedded secret",
                                          "api key", "private key")):
            return True
    return False


_REDACTED_MARKER_RE = re.compile(r"<redacted:\d+\s*chars?>", re.IGNORECASE)
_STRUCTURED_ID_OR_LOCATOR_RE = re.compile(
    r"^(?:"
    r"(?:gap|claim|finding|finding_package|finding_lead|hunt|dossier|score|evrel|adjudication|decision|"
    r"verdict|judge|chain|cell|pkg|unit|basis|verification)-[0-9a-f]{16,64}"
    r"|[A-Za-z0-9_./:-]*asr:[a-z0-9_]+:[0-9a-f]{16,64}"
    r"|[A-Za-z0-9_./-]+:[0-9]+(?:-[0-9]+)?(?:#b[0-9]+-[0-9]+@[0-9a-f]{64})?"
    r"|(?:source_excerpt_unavailable|source_excerpt_truncated):\s*[A-Za-z0-9_./:-]*asr:[a-z0-9_]+:[0-9a-f]{16,64}"
    r")$"
)


def _is_structured_locator_or_id(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    return bool(_STRUCTURED_ID_OR_LOCATOR_RE.fullmatch(value.strip()))


def _redact_lines(text: str, *, secret_context: bool) -> str:
    # Arguments over all lines: a call can hold its password on another line than its name.
    lines = redact_arguments_for_people(text).split("\n")
    return _REDACTED_MARKER_RE.sub(
        "[redacted]", "\n".join(redact_source_for_people(line, secret_context=secret_context) for line in lines))


def _redact_code_untruncated(text: str, *, secret_context: bool = False, exact_newlines: bool = False) -> str:
    norm = text.replace("\r\n", "\n").replace("\r", "\n") if isinstance(text, str) else ""
    if exact_newlines and norm and not norm.strip("\n"):
        return norm
    lead_nl = "\n" * (len(norm) - len(norm.lstrip("\n"))) if exact_newlines and norm else ""
    trail_nl = "\n" * (len(norm) - len(norm.rstrip("\n"))) if exact_newlines and norm.strip("\n") else ""
    cleaned = clean(text, keep_newlines=True, code=True)
    redacted = _redact_lines(cleaned, secret_context=secret_context)
    if exact_newlines:
        return f"{lead_nl}{redacted}{trail_nl}"
    return redacted


class _Projection:
    def __init__(self, limits: DossierLimits, *, secret_context: bool = False):
        self.limits = limits
        self.secret_context = secret_context
        self.cuts: list[dict[str, Any]] = []

    def text(self, value: Any, name: str, *, identity: bool = False) -> str:
        raw = clean(value, keep_newlines=True)
        redacted = raw if identity else redact_prose_for_people(raw, secret_context=self.secret_context)
        normalized = _REDACTED_MARKER_RE.sub("[redacted]", redacted)
        text, cut = bound(normalized, self.limits.text_chars)
        if cut:
            self.cuts.append({"field": name, **asdict(cut)})
        return text

    def rows(self, values: Sequence[Any], name: str, *, limit: int | None = None,
             preserve_order: bool = False) -> list[Any]:
        maximum = self.limits.evidence_rows if limit is None else limit
        ordered = list(values) if preserve_order else sorted(values, key=lambda row: canonical_json(row))
        if len(ordered) > maximum:
            self.cuts.append({"field": name, "omitted": len(ordered) - maximum, "unit": "rows",
                              "sha256": hashlib.sha256(canonical_json(ordered)).hexdigest()})
        return ordered[:maximum]

    def source_with_cut(self, text: str, name: str, *, exact_newlines: bool = False) -> tuple[str, Truncation | None]:
        norm = text.replace("\r\n", "\n").replace("\r", "\n") if isinstance(text, str) else ""
        if exact_newlines and norm and not norm.strip("\n"):
            return norm[:self.limits.code_chars], None
        lead_nl = "\n" * (len(norm) - len(norm.lstrip("\n"))) if exact_newlines and norm else ""
        trail_nl = "\n" * (len(norm) - len(norm.rstrip("\n"))) if exact_newlines and norm.strip("\n") else ""
        redacted = _redact_lines(clean(text, keep_newlines=True, code=True), secret_context=self.secret_context)
        out, cut = bound_lines(redacted, self.limits.code_lines, self.limits.code_chars)
        if cut:
            self.cuts.append({"field": name, **asdict(cut)})
            return out, cut
        if exact_newlines:
            candidate = f"{lead_nl}{out}{trail_nl}"
            if len(candidate) <= self.limits.code_chars and len(candidate.split("\n")) <= self.limits.code_lines + 1:
                return candidate, None
        return out, None

    def source(self, text: str, name: str, *, exact_newlines: bool = False) -> str:
        out, _cut = self.source_with_cut(text, name, exact_newlines=exact_newlines)
        return out


def _safe_str(value: Any, max_chars: int = 600, *, identity: bool = False, secret_context: bool = False) -> str:
    raw = clean(value, keep_newlines=True)
    if not identity:
        raw = redact_prose_for_people(raw, secret_context=secret_context)
    raw = _REDACTED_MARKER_RE.sub("[redacted]", raw)
    kept, _ = bound(raw, max_chars)
    return kept


def _build_classification_badge(
    *,
    title: str,
    weakness_cwe: str,
    security_predicate: str,
    ship_block: Mapping[str, str],
    sources: Sequence[Mapping[str, Any]],
    claim: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    pseudo_pkg = {"title": title}
    pseudo_dossier = {"weakness_cwe": weakness_cwe, "security_predicate": security_predicate}
    dim_key = dimension_of_package(pseudo_pkg, pseudo_dossier)
    dim = _DIM_BY_KEY.get(dim_key) if dim_key else None
    domain_id = dim.domain_id if dim else "unclassified"
    domain_label = dim.label if dim else "Unclassified"
    owasp = owasp_of_cwe_or_domain(weakness_cwe or None, domain_id if dim else None) or "unmapped"
    tier = _safe_str(claim.get("resolution_tier"), 120, identity=True)
    if not tier:
        cited_entities = {row["entity_id"] for row in evidence if row.get("entity_id")}
        cited_sources = (
            [row for row in sources if row.get("entity_id") in cited_entities]
            if cited_entities
            else []
        )
        methods = [
            row["mapping_method"]
            for row in cited_sources
            if row.get("mapping_method") and row["mapping_method"] != "not recorded"
        ]
        if methods:
            tier = methods[0]
        elif cited_sources:
            tier = "source_excerpt_bound"
        elif evidence:
            tier = "evidence_citation_only"
        else:
            tier = "not_recorded"
    reachability = _safe_str(claim.get("reachability"), 120, identity=True) or "unknown"
    raw_sev = (ship_block.get("technical_severity") or "").strip().lower()
    raw_floor = _safe_str(ship_block.get("technical_severity_floor"), 32, identity=True).lower()
    badge_sev = raw_sev if raw_sev else (f"unrated (floor: {raw_floor})" if raw_floor else "unassessed")
    return {
        "severity": badge_sev,
        "weakness_cwe": weakness_cwe or "not_recorded",
        "owasp_2025": owasp,
        "radar_domain_id": domain_id,
        "radar_domain_label": domain_label,
        "reachability_badge": reachability,
        "resolution_tier": tier,
        # Accepted claim/finding projections do not carry scanner corroboration.
        "corroborating_scanners": [],
        "ship_block_status": ship_block.get("status") or "not_recorded",
    }


def _build_adjudication_summary(
    *,
    finding: Mapping[str, Any],
    statement: str,
    preconditions: Sequence[str],
    evidence: Sequence[Mapping[str, Any]],
    sources: Sequence[Mapping[str, Any]],
    project: _Projection,
    secret_context: bool = False,
) -> dict[str, Any]:
    counted = [ev["relation_id"] for ev in evidence if ev["strength"] == "counted_direct"]
    analyst = [ev["relation_id"] for ev in evidence if ev["strength"] != "counted_direct"]
    basis_text = statement or "Accepted finding statement not supplied in projection."
    if preconditions:
        basis_text = _safe_str(
            f"{basis_text} Preconditions: {'; '.join(preconditions)}.", 900,
            secret_context=secret_context,
        )
    else:
        basis_text = _safe_str(
            f"{basis_text} Preconditions: not supplied in projection.", 900,
            secret_context=secret_context,
        )
    guard_note = "Guard analysis is not recorded in the accepted projection; citations are not a guard narrative."
    src_by_entity = {src["entity_id"]: src for src in sources if src.get("entity_id")}
    resolving: list[dict[str, str]] = []
    for ev in project.rows(evidence, "adjudication_summary.resolving_citations", limit=16, preserve_order=True):
        matched_src = src_by_entity.get(ev["entity_id"])
        path = matched_src["path"] if matched_src else ""
        if matched_src and matched_src.get("start_line") is not None:
            span = f"{matched_src['start_line']}-{matched_src.get('end_line') or matched_src['start_line']}"
        else:
            span = "not_recorded"
        resolving.append({
            "relation_id": ev["relation_id"],
            "locator": ev["locator"] or path or ev["entity_id"],
            "path": path,
            "line_span": span,
            "content_sha256": ev["content_sha256"],
        })
    independent = (finding.get("independence") or {}).get("independent")
    posture = ("independence_passed" if independent is True else
               "independence_failed" if independent is False else "not_recorded")
    return {
        "exploitability_basis": _safe_str(basis_text, 900, secret_context=secret_context) or "Not recorded.",
        "guard_bypass_summary": guard_note,
        "verifier_posture": posture,
        "counted_direct_citations": counted,
        "analyst_assessed_citations": analyst,
        "resolving_citations": resolving,
    }


def _build_poc_harness_summary(poc_view: Mapping[str, Any] | None, *, secret_context: bool = False) -> dict[str, Any]:
    if poc_view is None:
        return {
            "available": False,
            "compile_status": "not_available",
            "compile_only_verified": False,
            "safety_badge": "not_performed_by_policy",
            "generated_code_execution": "not_performed_by_policy",
            "runtime_verified": False,
            "summary": "No PoC harness outcome was attached. Generated code execution is not_performed_by_policy.",
        }
    compile_ok = poc_view["status"] == "compile_verified"
    reason = poc_view.get("reason") or poc_view.get("description") or poc_view["notice"]
    return {
        "available": True,
        "compile_status": poc_view["status"],
        "compile_only_verified": compile_ok,
        "safety_badge": "not_performed_by_policy",
        "generated_code_execution": "not_performed_by_policy",
        "runtime_verified": False,
        "summary": _safe_str(
            f"Status: {poc_view['status']} ({'compile-only verified' if compile_ok else 'not compile-verified'}). "
            f"{reason} Execution: not_performed_by_policy.",
            600,
            secret_context=secret_context,
        ),
    }


def _format_unified_patch_diff(
    patch: Mapping[str, Any] | None,
    sources: Sequence[Mapping[str, Any]] = (),
) -> str | None:
    """Derive a clean unified diff preview from an exact-edit patch and optional resolving excerpts."""
    if not isinstance(patch, Mapping):
        return None
    files = patch.get("files")
    if not isinstance(files, Sequence) or isinstance(files, (str, bytes)) or not files:
        return None

    line_maps: dict[str, dict[int, str]] = {}
    for src in sources:
        if not isinstance(src, Mapping):
            continue
        src_path = str(src.get("path") or "").strip().lstrip("/")
        start_line = src.get("start_line")
        excerpt = str(src.get("excerpt") or "")
        if not src_path or type(start_line) is not int or start_line < 1 or not excerpt:
            continue
        bucket = line_maps.setdefault(src_path, {})
        for offset, line_text in enumerate(excerpt.splitlines()):
            bucket.setdefault(start_line + offset, line_text)

    diff_lines: list[str] = []
    for file_entry in files:
        if not isinstance(file_entry, Mapping):
            continue
        rel_path = str(file_entry.get("path") or "unspecified").strip().lstrip("/") or "unspecified"
        edits = file_entry.get("edits")
        if not isinstance(edits, Sequence) or isinstance(edits, (str, bytes)) or not edits:
            continue
        is_new_file = bool(file_entry.get("absence_proof")) and not file_entry.get("before_sha256")
        from_hdr = "/dev/null" if is_new_file else f"a/{rel_path}"
        to_hdr = f"b/{rel_path}"
        file_hunks: list[str] = []
        known_lines = line_maps.get(rel_path, {})
        sorted_line_nos = sorted(known_lines)

        for edit in edits:
            if not isinstance(edit, Mapping):
                continue
            old_raw = str(edit.get("old") or "")
            new_raw = str(edit.get("new") or "")
            if not old_raw and not new_raw:
                continue
            old_seq = old_raw.splitlines()
            new_seq = new_raw.splitlines()
            start_byte = edit.get("start")
            end_byte = edit.get("end")
            byte_tag = (
                f"bytes [{start_byte}, {end_byte})"
                if isinstance(start_byte, int) and isinstance(end_byte, int)
                else ""
            )

            matched_start: int | None = None
            if old_seq and sorted_line_nos:
                n_old = len(old_seq)
                for candidate_ln in sorted_line_nos:
                    if all((candidate_ln + k) in known_lines for k in range(n_old)):
                        if [known_lines[candidate_ln + k] for k in range(n_old)] == old_seq:
                            matched_start = candidate_ln
                            break

            if matched_start is not None:
                ctx_before: list[str] = []
                ln = matched_start - 1
                while len(ctx_before) < 3 and ln in known_lines:
                    ctx_before.insert(0, known_lines[ln])
                    ln -= 1
                ctx_after: list[str] = []
                ln = matched_start + len(old_seq)
                while len(ctx_after) < 3 and ln in known_lines:
                    ctx_after.append(known_lines[ln])
                    ln += 1
                win_start = matched_start - len(ctx_before)
                before_win = [*ctx_before, *old_seq, *ctx_after]
                after_win = [*ctx_before, *new_seq, *ctx_after]
                raw_hunk = list(difflib.unified_diff(before_win, after_win, n=3, lineterm=""))
                for hline in raw_hunk[2:]:
                    if hline.startswith("@@ ") and win_start > 1:
                        # Shift 1-based window indices to actual file line numbers.
                        parts = hline.split(" ")
                        if len(parts) >= 4 and parts[1].startswith("-") and parts[2].startswith("+"):
                            def _shift_spec(spec: str, prefix: str) -> str:
                                body = spec[1:]
                                if "," in body:
                                    s_ln, s_cnt = body.split(",", 1)
                                    shifted = int(s_ln) + win_start - 1 if int(s_ln) > 0 else 0
                                    return f"{prefix}{shifted},{s_cnt}"
                                shifted = int(body) + win_start - 1 if int(body) > 0 else 0
                                return f"{prefix}{shifted}"
                            shifted_hdr = f"@@ {_shift_spec(parts[1], '-')} {_shift_spec(parts[2], '+')} @@"
                            if byte_tag:
                                shifted_hdr = f"{shifted_hdr} {byte_tag}"
                            file_hunks.append(shifted_hdr)
                            continue
                    file_hunks.append(hline)
            else:
                raw_hunk = list(difflib.unified_diff(old_seq, new_seq, n=3, lineterm=""))
                for hline in raw_hunk[2:]:
                    if hline.startswith("@@ ") and byte_tag:
                        file_hunks.append(f"{hline} {byte_tag}")
                    else:
                        file_hunks.append(hline)

        if file_hunks:
            diff_lines.append(f"--- {from_hdr}")
            diff_lines.append(f"+++ {to_hdr}")
            diff_lines.extend(file_hunks)

    return "\n".join(diff_lines) if diff_lines else None


def _build_remediation_guide(
    *,
    remedies: Sequence[Mapping[str, Any]],
    outcomes: Mapping[str, str],
    sources: Sequence[Mapping[str, Any]] = (),
    untruncated_patch: Mapping[str, Any] | None = None,
    project: _Projection | None = None,
) -> dict[str, Any]:
    tier = outcomes.get("Validation") or outcomes.get("Planning") or "not_available"
    if "Validation" not in outcomes and tier == "proposal_generated":
        tier = "proposal_only"
    violated = ""
    corrected = ""
    steps: list[str] = []
    checklist: list[str] = []
    canonical_patch: Mapping[str, Any] | None = None
    for row in remedies:
        if not violated and row.get("violated_invariant"):
            violated = row["violated_invariant"]
        if not corrected and row.get("corrected_invariant"):
            corrected = row["corrected_invariant"]
        if row.get("patch") is not None and (canonical_patch is None or row.get("stage") == "Validation"):
            canonical_patch = row["patch"]
        if row.get("corrected_invariant"):
            steps.append(f"Enforce invariant: {row['corrected_invariant']}")
        for iface in row.get("affected_interfaces") or ():
            steps.append(f"Update affected interface: {iface}")
        for prereq in row.get("deployment_prerequisites") or ():
            steps.append(f"Deployment prerequisite: {prereq}")
        for vc in row.get("validation_checks") or ():
            checklist.append(vc)
        if row.get("regression_safety"):
            checklist.append(f"Regression safety assertion: {row['regression_safety']}")
    if remedies:
        checklist.append(
            "Verify fix compiles cleanly and passes existing unit/integration suites in CI "
            "(runtime regression is not_performed_by_policy during review)."
        )
    else:
        checklist.append(
            "Verify fix compiles cleanly and passes existing unit/integration suites in CI "
            "(runtime regression is not_performed_by_policy during review)."
        )
    diff_patch = untruncated_patch if untruncated_patch is not None else canonical_patch
    proposed_diff = _format_unified_patch_diff(diff_patch, sources)
    if proposed_diff is not None and project is not None:
        proposed_diff, cut = bound_lines(proposed_diff, project.limits.code_lines, project.limits.code_chars)
        if cut:
            project.cuts.append({"field": "remediation_guide.proposed_diff", **asdict(cut)})
    dedup_steps = list(dict.fromkeys(steps))
    dedup_checks = list(dict.fromkeys(checklist))
    return {
        "validation_tier": tier,
        "violated_invariant": violated or "Not recorded in upstream remediation plan.",
        "corrected_invariant": corrected or "Not recorded in upstream remediation plan.",
        "proposed_diff": proposed_diff,
        "concrete_fix_steps": dedup_steps,
        "verification_checklist": dedup_checks,
    }


def audit_relation_ids(audit: AcceptedAudit, finding: Mapping[str, Any]) -> frozenset[str]:
    """Only a verified basis for these exact accepted finding bytes can extend excerpt selection."""
    basis = audit.basis(finding["claim_id"])
    if basis is None:
        return frozenset()
    if (basis.context.subject.finding_package_id.value != finding["finding_package_id"]
            or basis.context.subject.adjudication_id.value != finding["adjudication_id"]
            or basis.finding.sha256 != finding["sha256"]
            or basis.finding.path != finding["path"]):
        raise IntegrityError("dossier decision basis belongs to another accepted finding")
    return frozenset(row.relation_id for row in audit.relations(basis))


def _recover_decision_explanation(
    row: DecisionRecord,
    *,
    audit: AcceptedAudit,
    finding: Mapping[str, Any],
    provenance: Mapping[str, Any],
    judge_verdicts: Sequence[Mapping[str, Any]],
    adjudications: Sequence[Mapping[str, Any]],
    secret_context: bool,
) -> str | None:
    stored = row.context.explanation.text
    if stored is None or secret_context or "<redacted:" not in stored or audit.manifest is None:
        return stored
    if row.stage == Stage.ADJUDICATION:
        adj_id = row.context.subject.adjudication_id.value or finding.get("adjudication_id")
        matched_adj = next(
            (
                item for item in adjudications
                if isinstance(item, Mapping)
                and item.get("adjudication_id") == adj_id
                and item.get("claim_id") == finding.get("claim_id")
            ),
            None,
        )
        policy_hash = matched_adj.get("policy_sha256") if isinstance(matched_adj, Mapping) else None
        deciding = row.deciding_row.value if row.deciding_row is not None else ""
        redacted_row_prefix = f"Existing deciding row <redacted:{len(deciding)} chars>; "
        candidate = (
            f"Existing deciding row {deciding}; " + stored[len(redacted_row_prefix):]
            if deciding and stored.startswith(redacted_row_prefix)
            else stored
        )
        if isinstance(policy_hash, str) and len(policy_hash) == 64 and all(c in "0123456789abcdef" for c in policy_hash):
            needle_with_dot = f"policy=<redacted:{len(policy_hash) + 1} chars>"
            needle_no_dot = f"policy=<redacted:{len(policy_hash)} chars>."
            prefix = f"Existing deciding row {deciding}; "
            if candidate.startswith(prefix) and needle_with_dot in candidate:
                return candidate.replace(needle_with_dot, f"policy={policy_hash}.", 1)
            if candidate.startswith(prefix) and needle_no_dot in candidate:
                return candidate.replace(needle_no_dot, f"policy={policy_hash}.", 1)
        return stored
    if row.stage == Stage.SCORING:
        score_ids = {src.record_id.value for src in row.context.sources if src.record_id.value}
        finding_scores = [s for s in (finding.get("scores") or ()) if isinstance(s, Mapping)]
        matched_score = next((s for s in finding_scores if s.get("score_id") in score_ids), None)
        if matched_score is None and len(finding_scores) == 1 and not score_ids:
            matched_score = finding_scores[0]
        if matched_score is not None:
            provider = matched_score.get("provider") or {}
            for candidate in (provider.get("implementation"), provider.get("id")):
                if isinstance(candidate, str) and assignments_safe_prose_token(candidate):
                    needle = f"provider <redacted:{len(candidate)} chars>"
                    if needle in stored:
                        return stored.replace(needle, f"provider {candidate}", 1)
        return stored
    if row.stage == Stage.JUDGE_REVIEW:
        proj_sha = (provenance.get("projection") or {}).get("sha256")
        if not proj_sha or proj_sha != audit.manifest.origin.projection_sha256:
            return stored
        verdict_ids = {
            src.record_id.value for src in row.context.sources
            if src.sha256 == proj_sha and src.record_id.value
        }
        if not verdict_ids:
            return stored
        matched_verdict = next(
            (
                v for v in judge_verdicts
                if isinstance(v, Mapping)
                and v.get("verdict_id") in verdict_ids
                and (v.get("claim_id") is None or v.get("claim_id") == finding.get("claim_id"))
                and (v.get("verdict") is None or v.get("verdict") == row.outcome)
            ),
            None,
        )
        reason = matched_verdict.get("reason") if isinstance(matched_verdict, Mapping) else None
        if isinstance(reason, str) and reason:
            return reason.replace("\n", " ")[:MAX_EXPLANATION]
    return stored


def _decision_basis(audit: AcceptedAudit, finding: Mapping[str, Any], relations: Mapping[str, Mapping[str, Any]],
                    provenance: Mapping[str, Any], project: _Projection, *,
                    judge_verdicts: Sequence[Mapping[str, Any]] = (),
                    adjudications: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any]:
    identities = audit_relation_ids(audit, finding)
    if not identities <= set(relations):
        raise IntegrityError("dossier audit relations are absent from the accepted projection")
    basis = audit.basis(finding["claim_id"])
    if basis is None:
        return {"available": False, "reason": audit.unavailable_reason or "decision_basis_not_emitted",
                "coverage": [] if audit.manifest is None else [row.to_dict() for row in audit.manifest.coverage]}
    origin = basis.context.origin
    if (origin.ledger_head_sha256 != provenance.get("ledger_head_sha256")
            or origin.review_handoff_sha256 != (provenance.get("review_handoff") or {}).get("sha256")
            or {"path": basis.claim.path, "sha256": basis.claim.sha256} != provenance.get("projection")):
        raise IntegrityError("dossier audit basis does not bind this accepted ledger and review")
    evidence = []
    for relation in project.rows([row.to_dict() for row in audit.relations(basis)], "decision_basis.relations"):
        original = relations[relation["relation_id"]]
        evidence.append({key: project.text(relation[key], "decision_basis." + key, identity=key == "relation_id")
                         for key in ("relation_id", "predicate", "kind", "actor_role", "admissibility",
                                     "noncounted_reason")} | {
            "counted_by_existing_policy": relation["counted"],
            "entity_id": project.text(original["entity_id"], "decision_basis.entity_id", identity=True),
            "locator": project.text(
                original.get("locator"),
                "decision_basis.locator",
                identity=not project.secret_context and _is_structured_locator_or_id(original.get("locator")),
            ),
            "source": relation["source"],
            "notice": "Original policy attribution, not added supporting evidence."})
    linked = {ref.record_id for ref in basis.decisions}
    decisions = [{"record_id": record_id, "stage": row.stage.value, "outcome": row.outcome,
                  "reason_code": row.reason_code.value, "basis_status": row.basis_status.value,
                  "explanation": project.text(
                      _recover_decision_explanation(
                          row, audit=audit, finding=finding, provenance=provenance,
                          judge_verdicts=judge_verdicts, adjudications=adjudications,
                          secret_context=project.secret_context,
                      ),
                      "decision_basis.explanation",
                  ),
                  "explanation_absence_reason": row.context.explanation.absence_reason}
                 for record_id, row in audit.records_by_id.items()
                 if record_id in linked and isinstance(row, DecisionRecord)]
    verification = None
    if basis.verification.value is not None:
        record_id = basis.verification.value.record_id
        record = audit.records_by_id.get(record_id)
        if not isinstance(record, VerificationRecord):
            raise IntegrityError("dossier decision basis names a verification that is not in the accepted audit")
        verification = {
            "record_id": record_id, "status": record.status.value,
            "blindness": record.blindness.passed.to_dict(), "diversity": record.diversity.to_dict(),
            "confirmation_eligible": record.confirmation_eligible.to_dict(),
            "existing_r6_passed": record.existing_r6_passed.to_dict(),
            "predicates": project.rows([row.to_dict() for row in record.predicates], "decision_basis.predicates")}
    return {
        "available": True, "record_id": basis.record_id, "sha256": basis.sha256,
        "manifest": {"path": audit.reference.path, "sha256": audit.reference.sha256},
        "relations": evidence, "decisions": project.rows(decisions, "decision_basis.decisions"),
        "verification": verification, "verification_absence_reason": basis.verification.absence_reason,
        "judge_verdicts": project.rows([row.to_dict() for row in basis.judge_verdicts], "decision_basis.judges"),
        "required_predicates": [row.value for row in basis.required_predicates],
        "missing_predicates": [row.value for row in basis.missing_predicates],
        "coverage": [row.to_dict() for row in audit.manifest.coverage],
        "notice": "Judge dissent is nondeciding. Opposing, qualifying and noncounted citations are not new support."}


def _project_lean_verification(
    lean_verification: Mapping[str, Any] | None,
    project: _Projection,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(lean_verification, Mapping):
        return None, None
    raw_res = (
        lean_verification.get("result")
        if isinstance(lean_verification.get("result"), Mapping)
        else lean_verification
    )
    if not isinstance(raw_res, Mapping) or not raw_res.get("verdict"):
        return None, None
    raw_wit = (
        lean_verification.get("witness")
        if isinstance(lean_verification.get("witness"), Mapping)
        else (raw_res.get("witness") if isinstance(raw_res.get("witness"), Mapping) else None)
    )
    verdict = project.text(raw_res.get("verdict"), "lean.verdict", identity=True)
    proof_strength = project.text(raw_res.get("proof_strength") or "NONE", "lean.proof_strength", identity=True)
    correspondence_status = project.text(
        raw_res.get("correspondence_status") or "UNMODELED",
        "lean.correspondence_status",
        identity=True,
    )
    decl_raw = raw_res.get("declaration_name") or (raw_wit.get("declaration_name") if raw_wit else None)
    declaration_name = project.text(decl_raw, "lean.declaration_name", identity=True) if decl_raw else None
    axioms_used = [
        project.text(ax, "lean.axiom", identity=True)
        for ax in project.rows(raw_res.get("axioms_used") or (), "lean.axioms_used", limit=16, preserve_order=True)
        if str(ax).strip()
    ]
    lean_modules = [
        project.text(mod, "lean.module", identity=True)
        for mod in project.rows(raw_res.get("lean_modules") or (), "lean.lean_modules", limit=16, preserve_order=True)
        if str(mod).strip()
    ]
    witness_summary: str | None = None
    if raw_wit is not None:
        binding_parts: list[str] = []
        raw_bindings = raw_wit.get("witness_bindings")
        if isinstance(raw_bindings, Sequence) and not isinstance(raw_bindings, (str, bytes)):
            for b in project.rows(raw_bindings, "lean.witness.bindings", limit=8, preserve_order=True):
                if not isinstance(b, Mapping):
                    continue
                p_txt = project.text(b.get("parameter"), "lean.witness.parameter", identity=True)
                v_txt = project.text(b.get("lean_value"), "lean.witness.lean_value")
                c_txt = project.text(b.get("concrete_summary"), "lean.witness.concrete_summary")
                if p_txt:
                    binding_parts.append(f"{p_txt}={v_txt}" + (f" ({c_txt})" if c_txt else ""))
        exp_txt = project.text(raw_wit.get("expected_violation"), "lean.witness.expected_violation")
        combined_wit = "; ".join(binding_parts)
        if exp_txt:
            combined_wit = f"{combined_wit} -> {exp_txt}" if combined_wit else exp_txt
        if combined_wit:
            witness_summary = project.text(combined_wit, "lean.witness_summary")
    elif isinstance(raw_res.get("witness_summary"), str) and raw_res["witness_summary"].strip():
        witness_summary = project.text(raw_res["witness_summary"], "lean.witness_summary")

    summary_txt = project.text(raw_res.get("summary") or "", "lean.summary")
    record: dict[str, Any] = {
        "kind": "lean_formal_verification",
        "verdict": verdict,
        "proof_strength": proof_strength,
        "correspondence_status": correspondence_status,
        "declaration_name": declaration_name,
        "lean_modules": lean_modules,
        "kernel_checked": bool(raw_res.get("kernel_checked") is True),
        "leanchecker_verified": bool(raw_res.get("leanchecker_verified") is True),
        "axioms_used": axioms_used,
        "witness_summary": witness_summary,
        "summary": summary_txt,
    }
    if verdict == "model_proven_correspondence_assumed":
        notice = (
            "Lean 4 model theorem verified under assumed source-to-model correspondence; "
            "native source equivalence is not excerpt-proven."
        )
    else:
        notice = (
            "Lean 4 kernel verification attached in evidence register; formal obligations check modeled "
            "properties only and are not runtime execution."
        )
    return record, notice


def build_dossier(*, run_id: str, kind: DossierKind | str, finding: Mapping[str, Any],
                  claim: Mapping[str, Any], relations: Sequence[Mapping[str, Any]],
                  excerpts: Sequence[Mapping[str, Any]] = (), poc: Mapping[str, Any] | None = None,
                  poc_source: str | None = None, poc_compile: Mapping[str, Any] | None = None,
                  remediation: Sequence[Mapping[str, Any]] = (),
                  chains: Sequence[Mapping[str, Any]] = (), finding_paths: Sequence[Mapping[str, Any]] = (),
                  provenance: Mapping[str, Any],
                  gaps: Sequence[str] = (), limits: DossierLimits = DossierLimits(),
                  decision_audit: AcceptedAudit | None = None,
                  judge_verdicts: Sequence[Mapping[str, Any]] = (),
                  adjudications: Sequence[Mapping[str, Any]] = (),
                  remediate_missing_relations: bool = False,
                  lean_verification: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build a closed, deterministic model from already verified accepted records."""
    kind = DossierKind(kind)
    binding = FindingBinding.from_mapping({key: finding[key] for key in (
        "claim_id", "finding_package_id", "sha256")})
    if claim.get("claim_id") != binding.claim_id or claim.get("state") != finding["state"]:
        raise IntegrityError("dossier claim disagrees with its accepted finding")
    if kind == DossierKind.CONFIRMED_FINDING and finding["state"] != "confirmed":
        raise IntegrityError("a confirmed-finding dossier requires a confirmed finding")
    if kind == DossierKind.POC and poc is None:
        raise IntegrityError("a PoC dossier requires an accepted candidate outcome")
    project = _Projection(limits, secret_context=_is_secret_finding(finding, claim))
    evidence = []
    cited = set(finding.get("direct_evidence", ())) | set(finding.get("analyst_assessed_evidence", ()))
    by_id: dict[str, Mapping[str, Any]] = {}
    for row in relations:
        if isinstance(row, Mapping) and isinstance(row.get("relation_id"), str):
            by_id.setdefault(row["relation_id"], row)
    is_synthetic_isolation_fixture = (
        not remediate_missing_relations
        and claim.get("package_id") == "synthetic-document"
        and "synthetic_fixture_only" in (claim.get("preconditions") or ())
    )
    is_club_cohort = (
        not is_synthetic_isolation_fixture
        and (
            claim.get("cohort") == "independent_review_club"
            or finding.get("cohort") == "independent_review_club"
            or "independent_review_club" in (finding.get("origin_lanes") or ())
            or "independent_review_club" in (claim.get("origin_lanes") or ())
            or str(claim.get("package_id") or "").startswith(("club_package-", "independent_club:"))
            or any(
                str(pkg).startswith(("club_package-", "independent_club:"))
                for pkg in (finding.get("proposal_packages") or ())
            )
        )
    )
    missing_rels = sorted(cited - set(by_id))
    remediated_relation_gaps: list[str] = []
    if missing_rels:
        if remediate_missing_relations or is_club_cohort:
            cited = cited & set(by_id)
            remediated_relation_gaps.append(f"dossier_missing_projection_relations:{len(missing_rels)}")
        else:
            raise IntegrityError("dossier finding cites relations absent from the accepted projection")
    for relation in project.rows([by_id[key] for key in sorted(cited)], "evidence"):
        evidence.append({
            key: project.text(
                relation.get(key),
                "evidence." + key,
                identity=(
                    key in {"relation_id", "entity_id", "content_sha256", "retrieval_receipt_sha256", "shard_id"}
                    or (key == "locator" and not project.secret_context and _is_structured_locator_or_id(relation.get(key)))
                ),
            )
            for key in (
                "relation_id", "predicate", "kind", "admissibility", "entity_id",
                "entity_kind", "content_sha256", "locator", "shard_id",
                "retrieval_receipt_sha256",
            )
        } | {
            "complete": relation.get("complete") is True,
            "strength": "counted_direct" if relation["relation_id"] in finding.get("direct_evidence", ())
                        else "analyst_assessed_not_counted"})
    sources = []
    untruncated_sources: list[dict[str, Any]] = []
    for row in project.rows(excerpts, "sources", limit=limits.source_excerpts):
        src_path = project.text((row.get("location") or {}).get("path"), "source.path", identity=True)
        raw_excerpt_str = str(row.get("excerpt") or "")
        untruncated_sources.append({
            "path": src_path,
            "start_line": row.get("excerpt_start_line"),
            "excerpt": _redact_code_untruncated(raw_excerpt_str, secret_context=project.secret_context),
        })
        bounded_excerpt, src_cut = project.source_with_cut(raw_excerpt_str, "source.excerpt")
        src_entry: dict[str, Any] = {
            "entity_id": project.text(row.get("identity"), "source.identity", identity=True),
            "path": src_path,
            "source_id": project.text((row.get("location") or {}).get("source_id"), "source.id", identity=True),
            "file_sha256": project.text((row.get("location") or {}).get("file_sha256"), "source.hash", identity=True),
            "mapping_method": project.text((row.get("location") or {}).get("mapping_method") or "not recorded",
                                            "source.mapping"),
            "mapping_confidence": (row.get("location") or {}).get("confidence"),
            "mapping_ambiguous": (row.get("location") or {}).get("ambiguous"),
            "target_snapshot": project.text((row.get("location") or {}).get("target_snapshot"),
                                             "source.snapshot", identity=True),
            "start_line": row.get("excerpt_start_line"), "end_line": row.get("excerpt_end_line"),
            "excerpt": bounded_excerpt,
            "upstream_truncated": row.get("excerpt_truncated") is True,
        }
        if src_cut is not None:
            src_entry["truncation"] = asdict(src_cut)
        sources.append(src_entry)
    scores = []
    for score in project.rows(finding.get("scores", ()), "scores"):
        dimensions = {}
        for key in RISK_DIMENSIONS:
            dimension = score.get(key)
            dimensions[key] = None if dimension is None else {
                name: project.text(
                    dimension.get(name),
                    "risk." + key + "." + name,
                    identity=(
                        name == "scale"
                        and not project.secret_context
                        and isinstance(dimension.get(name), str)
                        and assignments_safe_prose_token(dimension.get(name))
                    ),
                )
                for name in ("scale", "rating", "value")}
        scores.append({"score_id": score["score_id"], "sha256": score["sha256"],
                       "provider": project.text((score.get("provider") or {}).get("id"), "score.provider", identity=True),
                       **dimensions, "missing_factors": sorted(score.get("missing_factors", ()))})
    poc_view = None
    if poc is not None:
        if poc.get("status") not in POC_STATUSES:
            raise IntegrityError("dossier PoC status is unsupported")
        verify_nonexecution_assurance(poc)
        poc_view = {key: project.text(poc.get(key), "poc." + key)
                    for key in ("status", "reason", "description")}
        poc_view.update(nonexecution_assurance())
        poc_view["notice"] = ("COMPILE VERIFIED ONLY - NOT RUNTIME PROOF" if poc["status"] == "compile_verified"
                              else "NOT RUNTIME PROOF - " + poc["status"].replace("_", " ").upper())
        poc_view["negative_control"] = "Compile-checked only when recorded; never observed to pass."
        poc_view["source"] = None if poc_source is None else project.source(poc_source, "poc.source")
        poc_view["files"] = {key: dict(ref) for key, ref in sorted((poc.get("files") or {}).items())
                             if key in {"source", "compile", "provenance"}}
        raw_comp = poc_compile if isinstance(poc_compile, Mapping) else {}
        raw_slim = raw_comp.get("slim_reproducer") if isinstance(raw_comp.get("slim_reproducer"), Mapping) else (
            poc.get("slim_reproducer") if isinstance(poc.get("slim_reproducer"), Mapping) else None
        )
        if isinstance(raw_slim, Mapping):
            raw_cmd = clean(raw_slim.get("one_line_command"), keep_newlines=False)
            redacted_cmd = _REDACTED_MARKER_RE.sub(
                "[redacted]",
                redact_source_for_people(raw_cmd, secret_context=project.secret_context),
            )
            bounded_cmd, cmd_cut = bound(redacted_cmd, project.limits.text_chars)
            if cmd_cut:
                project.cuts.append({"field": "poc.slim_reproducer.one_line_command", **asdict(cmd_cut)})
            raw_prev = raw_slim.get("preview_excerpt")
            poc_view["slim_reproducer"] = {
                "one_line_command": bounded_cmd,
                "file_name": project.text(raw_slim.get("file_name"), "poc.slim_reproducer.file_name", identity=True),
                "entrypoint": project.text(raw_slim.get("entrypoint"), "poc.slim_reproducer.entrypoint", identity=True),
                "control_entrypoint": project.text(
                    raw_slim.get("control_entrypoint"), "poc.slim_reproducer.control_entrypoint", identity=True
                ),
                "preview_excerpt": (
                    project.source(str(raw_prev), "poc.slim_reproducer.preview_excerpt")
                    if isinstance(raw_prev, str) and raw_prev
                    else None
                ),
            }
        static_chk = raw_comp.get("static_check")
        symbol_chk = raw_comp.get("symbol_check")
        quals = raw_comp.get("qualifications")
        if isinstance(static_chk, Mapping) or isinstance(symbol_chk, Mapping) or quals:
            static_view = None
            if isinstance(static_chk, Mapping):
                static_view = {
                    "status": project.text(static_chk.get("status"), "poc.compile_checks.static.status", identity=True),
                    "language": project.text(static_chk.get("language"), "poc.compile_checks.static.language", identity=True),
                    "compiler_verified": bool(static_chk.get("compiler_verified") is True),
                    "harness_entrypoint_detected": bool(static_chk.get("harness_entrypoint_detected") is True),
                    "oracle_or_control_pattern_detected": bool(static_chk.get("oracle_or_control_pattern_detected") is True),
                    "lexical_check_passed": bool(static_chk.get("lexical_check_passed") is True),
                    "stub_patterns_absent": bool(static_chk.get("stub_patterns_absent") is True),
                    "matched_target_symbols": [
                        project.text(sym, "poc.compile_checks.static.symbol", identity=True)
                        for sym in project.rows(static_chk.get("matched_target_symbols") or (), "poc.compile_checks.static.symbols")
                    ],
                }
            symbol_view = None
            if isinstance(symbol_chk, Mapping):
                symbol_view = {
                    "project_symbol_count": symbol_chk.get("project_symbol_count") if isinstance(symbol_chk.get("project_symbol_count"), int) else None,
                    "runtime_symbol_count": symbol_chk.get("runtime_symbol_count") if isinstance(symbol_chk.get("runtime_symbol_count"), int) else None,
                    "resolved_by_project": [
                        project.text(sym, "poc.compile_checks.symbol.resolved", identity=True)
                        for sym in project.rows(symbol_chk.get("resolved_by_project") or (), "poc.compile_checks.symbol.resolved")
                    ],
                    "unresolved": [
                        project.text(sym, "poc.compile_checks.symbol.unresolved", identity=True)
                        for sym in project.rows(symbol_chk.get("unresolved") or (), "poc.compile_checks.symbol.unresolved")
                    ],
                }
            poc_view["compile_checks"] = {
                "static_check": static_view,
                "symbol_check": symbol_view,
                "qualifications": [
                    project.text(q, "poc.compile_checks.qualifications")
                    for q in project.rows(quals or (), "poc.compile_checks.qualifications", preserve_order=True)
                ],
            }
    remedies = []
    untruncated_canonical_patch: dict[str, Any] | None = None
    for row in project.rows(remediation, "remediation"):
        details = {key: [project.text(item, "remediation." + key) for item in project.rows(
            row.get(key) or (), "remediation." + key)] for key in (
                "compatibility_effects", "affected_interfaces", "residual_risks", "deployment_prerequisites",
                "validation_checks", "scope_limitations")}
        specification = row.get("regression_spec") or {}
        safety = project.text(specification.get("safety_assertion"), "remediation.regression_safety")
        reg_spec_view: dict[str, Any] | None = None
        if isinstance(specification, Mapping):
            spec_before = project.text(specification.get("before"), "remediation.regression_spec.before")
            spec_after = project.text(specification.get("after"), "remediation.regression_spec.after")
            spec_pos = [
                project.text(item, "remediation.regression_spec.positive_cases")
                for item in project.rows(
                    specification.get("positive_cases") or (),
                    "remediation.regression_spec.positive_cases",
                    preserve_order=True,
                )
            ]
            spec_neg = [
                project.text(item, "remediation.regression_spec.negative_cases")
                for item in project.rows(
                    specification.get("negative_cases") or (),
                    "remediation.regression_spec.negative_cases",
                    preserve_order=True,
                )
            ]
            spec_fix = [
                project.text(item, "remediation.regression_spec.fixtures")
                for item in project.rows(
                    specification.get("fixtures") or (),
                    "remediation.regression_spec.fixtures",
                    preserve_order=True,
                )
            ]
            spec_assert = [
                project.text(item, "remediation.regression_spec.assertions")
                for item in project.rows(
                    specification.get("assertions") or (),
                    "remediation.regression_spec.assertions",
                    preserve_order=True,
                )
            ]
            if any((spec_before, spec_after, safety, spec_pos, spec_neg, spec_fix, spec_assert)):
                reg_spec_view = {
                    "before": spec_before,
                    "after": spec_after,
                    "safety_assertion": safety,
                    "positive_cases": spec_pos,
                    "negative_cases": spec_neg,
                    "fixtures": spec_fix,
                    "assertions": spec_assert,
                }
        checks = row.get("checks") or {}
        check_views = []
        for name in (
            "patch_applicability", "policy", "semantic_review", "static_checks", "build",
            "regression_compile", "runtime_regression",
        ):
            if name not in checks or not isinstance(checks[name], Mapping):
                continue
            raw_chk = checks[name]
            chk_reason = raw_chk.get("reason")
            sidecar = raw_chk.get("sidecar") if isinstance(raw_chk.get("sidecar"), Mapping) else None
            sidecar_summary: dict[str, Any] | None = None
            if sidecar is not None:
                if name == "build":
                    tool_info = sidecar.get("tool") if isinstance(sidecar.get("tool"), Mapping) else {}
                    base_info = sidecar.get("baseline") if isinstance(sidecar.get("baseline"), Mapping) else {}
                    patch_info = sidecar.get("patched") if isinstance(sidecar.get("patched"), Mapping) else {}
                    sidecar_summary = {
                        "compiler": project.text(tool_info.get("compiler"), "validation.build.compiler", identity=True),
                        "baseline_exit_code": base_info.get("exit_code") if isinstance(base_info.get("exit_code"), int) else None,
                        "patched_exit_code": patch_info.get("exit_code") if isinstance(patch_info.get("exit_code"), int) else None,
                    }
                elif name == "static_checks" and isinstance(sidecar.get("static_patch_validation"), Mapping):
                    spv = sidecar["static_patch_validation"]
                    sidecar_summary = {
                        "validation_tier": project.text(spv.get("validation_tier"), "validation.static.tier", identity=True),
                        "lexical_checks_passed": spv.get("lexical_checks_passed") if isinstance(spv.get("lexical_checks_passed"), bool) else None,
                        "guard_pattern_detected": spv.get("guard_pattern_detected") if isinstance(spv.get("guard_pattern_detected"), bool) else None,
                        "function_names_preserved": spv.get("function_names_preserved") if isinstance(spv.get("function_names_preserved"), bool) else None,
                    }
                elif name == "semantic_review" and isinstance(sidecar.get("assessment"), Mapping):
                    assess = sidecar["assessment"]
                    if not chk_reason and isinstance(assess.get("reason"), str):
                        chk_reason = assess["reason"]
                    sidecar_summary = {
                        "decision": project.text(assess.get("decision"), "validation.semantic.decision", identity=True),
                        "reason": project.text(assess.get("reason"), "validation.semantic.reason"),
                    }
            chk_entry: dict[str, Any] = {
                "dimension": name,
                "status": project.text(raw_chk.get("status"), "validation.status"),
                "reason": project.text(chk_reason, "validation.reason"),
                "artifact": raw_chk.get("artifact"),
            }
            if sidecar_summary is not None:
                chk_entry["details"] = sidecar_summary
            check_views.append(chk_entry)
        patch_view = None
        if row.get("patch") is not None:
            patch = row["patch"]
            files = []
            untruncated_files = []
            for file in project.rows(patch["files"], "remediation.patch.files"):
                name = "remediation.patch." + file["path"]
                selected_edits = project.rows(file["edits"], name + ".edits", preserve_order=True)
                edits = [{"start": edit["start"], "end": edit["end"],
                          "old": project.source(edit["old"], name + f".edits[{index}].old", exact_newlines=True),
                          "new": project.source(edit["new"], name + f".edits[{index}].new", exact_newlines=True)}
                         for index, edit in enumerate(selected_edits)]
                untruncated_edits = [
                    {
                        "start": edit["start"],
                        "end": edit["end"],
                        "old": _redact_code_untruncated(edit["old"], secret_context=project.secret_context, exact_newlines=True),
                        "new": _redact_code_untruncated(edit["new"], secret_context=project.secret_context, exact_newlines=True),
                    }
                    for edit in selected_edits
                ]
                files.append({"path": file["path"], "before_sha256": file["before_sha256"],
                              "absence_proof": file["absence_proof"], "edits": edits})
                untruncated_files.append({"path": file["path"], "before_sha256": file["before_sha256"],
                                          "absence_proof": file["absence_proof"], "edits": untruncated_edits})
            patch_view = {"artifact": dict(patch["artifact"]), "schema": patch["schema"], "files": files}
            if untruncated_canonical_patch is None or row.get("stage") == "Validation":
                untruncated_canonical_patch = {
                    "artifact": dict(patch["artifact"]),
                    "schema": patch["schema"],
                    "files": untruncated_files,
                }
        remedy_record = {key: project.text(row.get(key), "remediation." + key)
                         for key in ("stage", "status", "reason", "violated_invariant", "corrected_invariant",
                                     )} | details | {
            "artifact": row.get("artifact"), "patch": patch_view,
            "regression_safety": safety, "checks": check_views,
            "runtime_regression": "not_performed_by_policy",
            "notice": "Proposal/checks only. Not fixed, resolved, or regression verified."}
        if reg_spec_view is not None:
            remedy_record["regression_spec"] = reg_spec_view
        remedies.append(remedy_record)
    chain_views = []
    for row in project.rows(chains, "chains"):
        chain_views.append({key: project.text(row.get(key), "chain." + key, identity=key == "chain_id")
                            for key in ("chain_id", "status", "objective")} | {
            "qualifications": [project.text(item, "chain.qualification")
                               for item in project.rows(row.get("qualifications", ()), "chain.qualifications")]})
    gap_list = set(gaps) | set(finding.get("gap_ids", ())) | set(remediated_relation_gaps)
    if not sources:
        gap_list.add("source_excerpt_unavailable: no resolving source excerpt was available")
    if any(row["upstream_truncated"] for row in sources):
        gap_list.add("source_excerpt_truncated: accepted retrieval returned bounded source")
    identity = {"run_id": run_id, "kind": kind.value, "finding": binding.as_dict()}
    title_proj = project.text(finding.get("title"), "title")
    lane_proj = project.text(finding.get("lane"), "lane")
    statement_proj = project.text(claim.get("statement"), "statement")
    cwe_proj = project.text(claim.get("weakness_cwe"), "weakness")
    pred_proj = project.text(claim.get("security_predicate"), "security_predicate")
    precond_proj = [project.text(item, "precondition")
                    for item in project.rows(claim.get("preconditions", ()), "preconditions")]
    raw_sb_map = finding.get("ship_block") or {}
    ship_proj = {key: project.text(raw_sb_map.get(key), "shipment." + key,
                                   identity=key == "policy")
                 for key in ("policy", "status", "technical_severity")}
    missing_preds = sorted(finding.get("missing_predicates", ()))
    gaps_proj = [
        project.text(item, "gap", identity=not project.secret_context and _is_structured_locator_or_id(item))
        for item in sorted(gap_list)
    ]

    classification_badge = _build_classification_badge(
        title=title_proj,
        weakness_cwe=cwe_proj,
        security_predicate=pred_proj,
        ship_block={**ship_proj, "technical_severity_floor": str(raw_sb_map.get("technical_severity_floor") or "")},
        sources=sources,
        claim=claim,
        evidence=evidence,
    )
    missing_rel_set = set(missing_rels)
    path_rows = []
    for path in finding_paths:
        pin = path["citation"]
        if (remediate_missing_relations or is_club_cohort) and pin["relation_id"] in missing_rel_set:
            continue
        relation = by_id.get(pin["relation_id"])
        alternate_context = (relation is not None and relation.get("shard_id") == ALT_PATH_SHARD
                             and path["status"] == "unverified" and relation.get("complete") is True
                             and relation.get("retrieval_receipt_sha256") and relation.get("provenance") is None
                             and relation.get("kind") in {"supports", "qualifies"})
        if (path["claim_id"] != binding.claim_id or path["adjudication_id"] != finding["adjudication_id"]
                or path["manifest_sha256"] != (provenance.get("source_manifest") or {}).get("sha256")
                or (pin["relation_id"] not in cited and not alternate_context) or relation is None
                or any(pin[key] != relation.get(key) for key in pin)
                or relation.get("claim_id") != binding.claim_id or relation.get("entity_kind") != "dataflow_path"
                or relation.get("predicate") != "source_to_sink_reachability"
                or (relation.get("kind") != "supports" and not alternate_context)):
            raise IntegrityError("dossier finding path disagrees with the accepted finding or evidence pins")
        for row in cited_path_rows(path):
            path_rows.append({key: project.text(value, "finding_path." + key,
                                                identity=key == "references" or row.stage in {
                                                    "Producer evidence", "Retrieval receipt", "Accepted shard",
                                                    "Snapshot / manifest"})
                              for key, value in asdict(row).items()})
    # Historical timeline rows had no authenticated path citation. Do not upgrade them.
    adjudication_summary = _build_adjudication_summary(
        finding=finding,
        statement=statement_proj,
        preconditions=precond_proj,
        evidence=evidence,
        sources=sources,
        project=project,
        secret_context=project.secret_context,
    )
    poc_harness_summary = _build_poc_harness_summary(poc_view, secret_context=project.secret_context)
    remediation_guide = _build_remediation_guide(
        remedies=remedies,
        outcomes={row["stage"]: project.text(row.get("status"), "remediation.status") for row in remediation},
        sources=untruncated_sources,
        untruncated_patch=untruncated_canonical_patch,
        project=project,
    )

    audit_view = None if decision_audit is None else _decision_basis(
        decision_audit, finding, by_id, provenance, project,
        judge_verdicts=judge_verdicts, adjudications=adjudications)
    lean_ev_record, lean_notice = _project_lean_verification(lean_verification, project)
    all_evidence = [*evidence, lean_ev_record] if lean_ev_record is not None else evidence
    dossier_notices = [*NOTICES, lean_notice] if lean_notice is not None else list(NOTICES)
    return {
        "schema": DOSSIER_SCHEMA,
        "dossier_id": "dossier-" + hashlib.sha256(canonical_json(identity)).hexdigest(),
        **identity, "visibility": "protected_developer", "renderer": RENDERER,
        "title": title_proj,
        "state": finding["state"], "lane": lane_proj,
        "statement": statement_proj,
        "weakness_cwe": cwe_proj,
        "security_predicate": pred_proj,
        "preconditions": precond_proj,
        "ship_block": ship_proj,
        "missing_predicates": missing_preds,
        "classification_badge": classification_badge,
        "taint_path_timeline": [],
        "finding_path_rows": path_rows,
        "adjudication_summary": adjudication_summary,
        "poc_harness_summary": poc_harness_summary,
        "remediation_guide": remediation_guide,
        "evidence": all_evidence, "sources": sources, "scores": scores, "chains": chain_views,
        "poc": poc_view, "remediation": remedies,
        **({} if audit_view is None else {"decision_basis": audit_view}),
        "notices": dossier_notices, "gaps": gaps_proj,
        "truncations": project.cuts,
        "provenance": {key: value for key, value in sorted(provenance.items()) if key in {
            "review_handoff", "poc_handoff", "remediation_planning_handoff", "remediation_validation_handoff",
            "finding_artifact", "projection", "ledger_head_sha256", "configuration_sha256",
            "settings_sha256", "attack_chain_manifest", "source_manifest"}},
    }



def _normalize_dossier_value(value: Any) -> Any:
    if isinstance(value, str):
        return _REDACTED_MARKER_RE.sub("[REDACTED]", value)
    if isinstance(value, Mapping):
        return {k: _normalize_dossier_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_dossier_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_normalize_dossier_value(v) for v in value)
    return value


def _to_truncation(raw: Any) -> Truncation | None:
    if isinstance(raw, Mapping):
        omitted = raw.get("omitted")
        unit = raw.get("unit")
        sha = raw.get("sha256")
        if isinstance(omitted, int) and not isinstance(omitted, bool) and omitted > 0 and isinstance(unit, str) and isinstance(sha, str):
            return Truncation(omitted=omitted, unit=unit, sha256=sha)
    return None


def _code_with_cut(value: Any, limits: Limits, *, caption: str = "", upstream_cut: Truncation | None = None) -> Code:
    built = code(value, limits, caption=caption)
    if built.truncation is None and upstream_cut is not None:
        return Code(built.text, upstream_cut, built.caption)
    return built


def dossier_document(dossier: Mapping[str, Any], *, source_date_epoch: int = 0) -> Document:
    """Technical dossier document over verified accepted records."""
    if dossier.get("schema") != DOSSIER_SCHEMA:
        raise IntegrityError("unsupported dossier model")
    dossier = _normalize_dossier_value(dossier)
    limits = Limits(text_chars=16000, value_chars=1200, code_lines=200, code_chars=32000, rows=256, ids=32)
    badge = dossier.get("classification_badge") or {}
    adj = dossier.get("adjudication_summary") or {}
    poc_sum = dossier.get("poc_harness_summary") or {}
    rem_guide = dossier.get("remediation_guide") or {}

    cuts_by_field: dict[str, list[Truncation]] = {}
    for raw_cut in dossier.get("truncations") or ():
        if isinstance(raw_cut, Mapping) and isinstance(raw_cut.get("field"), str):
            parsed_cut = _to_truncation(raw_cut)
            if parsed_cut is not None:
                cuts_by_field.setdefault(raw_cut["field"], []).append(parsed_cut)

    def _first_cut(field_name: str) -> Truncation | None:
        entries = cuts_by_field.get(field_name)
        return entries[0] if entries else None

    reachability = badge.get("reachability_badge") or "unknown"
    reachability_display = "unresolved" if reachability == "unknown" else reachability
    claim_badges: tuple[str, ...] = (
        (dossier["state"], reachability)
        if reachability not in {"unknown", "not_recorded", ""} and reachability in VERDICT_COLOR
        else (dossier["state"],)
    )
    owasp = badge.get("owasp_2025") or "unmapped"
    radar_label = badge.get("radar_domain_label") or "Unclassified"
    radar_id = badge.get("radar_domain_id") or "unclassified"
    res_tier = badge.get("resolution_tier") or "not_recorded"
    scanners = ", ".join(badge.get("corroborating_scanners") or ()) or "not recorded"

    badge_sev_raw = str(badge.get("severity") or "").strip()
    sev_stat_label = (
        dossier["ship_block"]["technical_severity"]
        or (badge_sev_raw.upper() if "floor:" in badge_sev_raw.lower() else "UNASSESSED")
    )

    sec = 0

    def _next_sec(title: str, anchor: str) -> Heading:
        nonlocal sec
        sec += 1
        return Heading(1, f"{sec}. {title}", anchor)

    citation_evidence = [
        row for row in dossier["evidence"]
        if isinstance(row, Mapping) and row.get("kind") != "lean_formal_verification"
    ]
    lean_evidence = [
        row for row in dossier["evidence"]
        if isinstance(row, Mapping) and row.get("kind") == "lean_formal_verification"
    ]

    blocks: list[Any] = [
        Stats((Stat("Finding", dossier["state"].upper(), dossier["state"]),
               Stat("Technical severity", sev_stat_label),
               Stat("Evidence citations", str(len(citation_evidence))),
               Stat("Runtime proof", "NOT RUN", "insufficient_evidence"))),
    ]
    if dossier.get("notices"):
        blocks.append(Box(BoxKind.PROVENANCE, "Assurance and handling", chip="SCOPE",
                          items=(bullets(dossier["notices"], limits, chars=limits.text_chars),)))

    blocks.extend([
        _next_sec("Classification and Scope", "classification"),
        Box(BoxKind.CLAIM, dossier["title"] or "Title not supplied", badges=claim_badges,
            items=(
                Para(dossier["statement"] or "Claim statement not supplied in accepted projection."),
                Fields((
                    field("Claim", dossier["finding"]["claim_id"], limits, mono=True),
                    field("Finding package", dossier["finding"]["finding_package_id"], limits, mono=True),
                    field(
                        "Weakness / consequence",
                        (dossier["weakness_cwe"] or "not supplied")
                        + " / "
                        + (dossier["security_predicate"] or "not supplied"),
                        limits,
                    ),
                    field("OWASP Top 10 (2025)", owasp, limits, mono=True),
                    field("Security domain", f"{radar_label} ({radar_id})", limits),
                    field("Reachability", reachability_display, limits, mono=True),
                    field("Resolution tier", res_tier, limits, mono=True),
                    field("Corroborating scanners", scanners, limits, mono=True),
                    field("Shipment policy", dossier["ship_block"]["policy"] or "not supplied", limits),
                    field("Shipment decision", dossier["ship_block"]["status"] or "not supplied", limits),
                )),
                Para("Preconditions", muted=True),
                bullets(dossier["preconditions"] or ["None recorded."], limits, chars=limits.text_chars),
            )),
        _next_sec("Source-to-Sink Flow and Reachability", "taint-timeline"),
    ])
    has_structured_path = bool(dossier.get("finding_path_rows") or dossier.get("taint_path_timeline"))
    dossier_for_citations = {**dossier, "evidence": citation_evidence} if lean_evidence else dossier
    if has_structured_path and (flow_diagram := build_dossier_flow_diagram(dossier_for_citations)) is not None:
        blocks.append(flow_diagram)
    path_rows = attack_path(dossier_for_citations, citations(dossier_for_citations))
    path_intro = (
        "Static evidence only; source excerpts and unordered citations do not establish a runtime path."
        if dossier.get("finding_path_rows")
        else (
            "Ordered taint/dataflow path not supplied in accepted projection; "
            "cited locations are unordered predicate evidence and source excerpts are not joined into a path."
        )
    )
    blocks.append(Box(
        BoxKind.EVIDENCE if dossier.get("finding_path_rows") else BoxKind.GAP,
        "Cited static path" if dossier.get("finding_path_rows") else "Static path status (unverified link)",
        items=(
            Para(path_intro, muted=True),
            table(
                ("Stage", "Accepted Path Evidence / Limits", "Citations"),
                [(row.stage, row.assessment, row.references) for row in path_rows],
                limits,
                widths=(0.22, 0.62, 0.16),
                mono=(False, False, True),
            ),
        ),
    ))

    blocks.append(_next_sec("Adjudication and Risk Assessment", "adjudication"))
    if adj:
        posture_val = adj.get("verifier_posture") or "not_recorded"
        adj_items: list[Any] = [
            Fields((
                field("Verifier posture", posture_val, limits, mono=True),
                field("Counted direct citations", str(len(adj.get("counted_direct_citations") or ())), limits, mono=True),
                field("Analyst-assessed citations", str(len(adj.get("analyst_assessed_citations") or ())), limits, mono=True),
            )),
            Para("Accepted claim basis: " + (adj.get("exploitability_basis") or "Not recorded.")),
            Para("Guard evaluation: " + (adj.get("guard_bypass_summary") or "Not recorded."), muted=True),
        ]
        if posture_val == "not_recorded":
            adj_items.append(Para(
                "Independent verification: not supplied on the accepted finding projection; "
                "confirmation state alone does not establish independent verification.",
                muted=True,
            ))
        if adj.get("resolving_citations") and not citation_evidence:
            adj_items.append(table(
                ("Relation", "Locator", "Line Span", "Content SHA-256"),
                [(c["relation_id"], c["locator"], c["line_span"], c["content_sha256"][:16])
                 for c in adj["resolving_citations"]],
                limits,
                widths=(0.24, 0.42, 0.14, 0.20),
                mono=(True, True, True, True),
            ))
        blocks.append(Box(BoxKind.VERIFICATION, "Adjudication rationale and guard analysis", items=tuple(adj_items)))

    if dossier["scores"]:
        for score in dossier["scores"]:
            score_rows = [
                (
                    name.replace("_", " "),
                    "Unassessed" if score[name] is None else (score[name]["rating"] or "Unassessed"),
                    "-" if score[name] is None or not score[name]["scale"] else score[name]["scale"],
                )
                for name in RISK_DIMENSIONS
            ]
            score_items: list[Any] = [
                Para("Risk dimensions are assessed independently and never combined into a single score.", muted=True),
                table(("Dimension", "Rating", "Scale"), score_rows, limits, widths=(0.44, 0.24, 0.28)),
                Fields((field("Score identity", score["score_id"], limits, mono=True),)),
            ]
            if score.get("missing_factors"):
                score_items.append(bullets(["Missing factor: " + item for item in score["missing_factors"]], limits))
            blocks.append(Box(BoxKind.EVIDENCE, f"Risk assessment ({score['provider']})", items=tuple(score_items)))
    else:
        blocks.append(Box(BoxKind.GAP, "Risk scores unavailable", items=(
            Para("No accepted score package. Technical severity, exploitability confidence, environmental impact, and remediation priority remain unassessed."),
        )))

    blocks.append(_next_sec("Evidence Register and Resolving Source", "evidence"))
    ev_items: list[Any] = []
    if citation_evidence:
        ev_rows = [
            (
                f"E{idx}",
                row["predicate"].replace("_", " "),
                "direct" if row["strength"] == "counted_direct" else "analyst (uncounted)",
                row["admissibility"],
                row["relation_id"],
                row["locator"] or row["entity_id"],
                (row["content_sha256"] or "")[:16],
            )
            for idx, row in enumerate(citation_evidence, start=1)
        ]
        ev_items.append(table(
            ("Ref", "Predicate", "Weight", "Admissibility", "Relation ID", "Locator / Entity", "SHA-256"),
            ev_rows,
            limits,
            widths=(0.06, 0.17, 0.12, 0.14, 0.18, 0.21, 0.12),
            mono=(True, False, False, True, True, True, True),
        ))
    else:
        ev_items.append(Para("Supporting evidence citations: none supplied in the accepted finding projection.", muted=True))
    if dossier["missing_predicates"]:
        ev_items.extend([
            Para("Missing proof predicates", muted=True),
            bullets(dossier["missing_predicates"], limits, chars=limits.text_chars),
        ])
    else:
        ev_items.append(Para("Missing proof predicates: none recorded in the accepted finding.", muted=True))
    blocks.append(Box(
        BoxKind.GAP if dossier["missing_predicates"] else BoxKind.EVIDENCE,
        f"Evidence register ({len(citation_evidence)} citation(s))",
        items=tuple(ev_items),
    ))
    if lean_evidence:
        blocks.append(_next_sec("Lean 4 Formal Verification", "lean-verification"))
        for lrow in lean_evidence:
            lverdict = str(lrow.get("verdict") or "inconclusive")
            lbox_kind = (
                BoxKind.VERIFICATION
                if lverdict in {"corroborated_by_counterexample", "refuted_by_proof"}
                else BoxKind.EVIDENCE
            )
            lfields: list[Any] = [
                field("Verdict", lverdict, limits, mono=True),
                field("Proof strength", str(lrow.get("proof_strength") or "NONE"), limits, mono=True),
                field("Source correspondence", str(lrow.get("correspondence_status") or "UNMODELED"), limits, mono=True),
            ]
            if lrow.get("declaration_name"):
                lfields.append(field("Declaration", str(lrow["declaration_name"]), limits, mono=True))
            if lrow.get("lean_modules"):
                lfields.append(
                    field("Lean modules", ", ".join(str(m) for m in lrow["lean_modules"]), limits, mono=True)
                )
            lfields.append(
                field(
                    "Kernel / leanchecker",
                    f"kernel={'yes' if lrow.get('kernel_checked') else 'no'}, "
                    f"leanchecker={'yes' if lrow.get('leanchecker_verified') else 'no'}",
                    limits,
                    mono=True,
                )
            )
            axioms_str = ", ".join(str(a) for a in (lrow.get("axioms_used") or ())) or "none"
            lfields.append(field("Axioms used", axioms_str, limits, mono=True))
            litems: list[Any] = [Fields(tuple(lfields))]
            if lrow.get("summary"):
                litems.append(Para(str(lrow["summary"])))
            if lrow.get("witness_summary"):
                litems.append(Para("Counterexample witness: " + str(lrow["witness_summary"]), muted=True))
            blocks.append(Box(lbox_kind, "Lean 4 kernel obligation outcome", chip="LEAN 4", items=tuple(litems)))

    # Deduplicate identical (path, start_line, end_line, excerpt) blocks while retaining every resolving entity.
    cited_entities = {row["entity_id"] for row in citation_evidence if row.get("entity_id")}
    grouped_sources: list[dict[str, Any]] = []
    seen_excerpts: dict[tuple[Any, ...], dict[str, Any]] = {}
    for row in dossier["sources"]:
        dedup_key = (row.get("path"), row.get("start_line"), row.get("end_line"), row.get("file_sha256"), row.get("excerpt"))
        if dedup_key in seen_excerpts:
            entry = seen_excerpts[dedup_key]
            if row.get("entity_id") and row["entity_id"] not in entry["entities"]:
                entry["entities"].append(row["entity_id"])
            if row.get("mapping_method") and row["mapping_method"] not in entry["methods"]:
                entry["methods"].append(row["mapping_method"])
        else:
            entry = {
                "row": row,
                "entities": [row["entity_id"]] if row.get("entity_id") else [],
                "methods": [row["mapping_method"]] if row.get("mapping_method") else [],
            }
            seen_excerpts[dedup_key] = entry
            grouped_sources.append(entry)

    src_cut_queue = list(cuts_by_field.get("source.excerpt") or ())
    for entry in grouped_sources:
        row = entry["row"]
        line_label = (
            f"{row['start_line']}-{row['end_line']}"
            if row.get("start_line") is not None and row.get("end_line") is not None
            else "unmapped"
        )
        title_loc = f"{row['path']}:{line_label}" if row.get("path") else "Source mapping"
        is_cited_support = bool(cited_entities and any(ent in cited_entities for ent in entry["entities"]))
        attribution_note = (
            "Cited finding evidence"
            if is_cited_support
            else "Audited decision-basis context (not cited as supporting finding evidence)"
        )
        row_cut = _to_truncation(row.get("truncation"))
        if row_cut is None and src_cut_queue:
            excerpt_txt = str(row.get("excerpt") or "")
            if excerpt_txt.count("\n") + 1 >= 40 or len(excerpt_txt) >= 4000 or len(grouped_sources) == 1:
                row_cut = src_cut_queue.pop(0)
        blocks.append(Box(BoxKind.EVIDENCE if is_cited_support else BoxKind.PROVENANCE, title_loc, items=(
            Fields((
                field("Resolving entities", ", ".join(entry["entities"]) or "not recorded", limits, mono=True),
                field("Attribution", attribution_note, limits),
                field("File SHA-256", row["file_sha256"], limits, mono=True),
                field("Mapping", f"{', '.join(entry['methods'])} (confidence={row['mapping_confidence']}, ambiguous={row['mapping_ambiguous']})", limits),
            )),
            _code_with_cut(
                row["excerpt"],
                limits,
                caption=f"Lines {line_label} | inert, secret-redacted source excerpt",
                upstream_cut=row_cut,
            ),
        )))

    basis = dossier.get("decision_basis")
    if basis is not None:
        blocks.append(_next_sec("Protected decision basis", "decision-basis"))
        if not basis["available"]:
            unavail_items: list[Any] = [Para(f"Reason: {basis['reason']}")]
            if basis.get("coverage"):
                unavail_items.append(bullets(
                    [f"{row['population']}: emitted {row['emitted']}, omitted {row['omitted']}, "
                     f"unavailable {row['unavailable']}; reason {row['reason']}" for row in basis["coverage"]],
                    limits,
                    chars=limits.text_chars,
                ))
            blocks.append(Box(BoxKind.GAP, "Decision basis unavailable", items=tuple(unavail_items)))
        else:
            blocks.append(Box(BoxKind.PROVENANCE, "Accepted decision projection", items=(
                Para(basis["notice"], muted=True),
                Fields((field("Record", basis["record_id"], limits, mono=True),)),
            )))
            for row in basis["decisions"]:
                blocks.append(Box(BoxKind.PROVENANCE, row["stage"].replace("_", " "), items=(
                    Fields((field("Outcome", row["outcome"], limits),
                            field("Reason", row["reason_code"], limits))),
                    Para(row["explanation"] or str(row["explanation_absence_reason"])),
                )))
            if basis["relations"]:
                rel_rows = [
                    (
                        row["relation_id"],
                        row["actor_role"],
                        row["predicate"],
                        row["kind"],
                        row["admissibility"],
                        "yes" if row["counted_by_existing_policy"] else f"no ({row['noncounted_reason']})",
                        row["locator"],
                    )
                    for row in basis["relations"]
                ]
                blocks.append(Box(BoxKind.EVIDENCE, "Audited decision relations", items=(
                    table(
                        ("Citation", "Actor", "Predicate", "Kind", "Admissibility", "Counted", "Location"),
                        rel_rows,
                        limits,
                        widths=(0.18, 0.13, 0.16, 0.11, 0.13, 0.13, 0.16),
                        mono=(True, True, False, False, True, False, True),
                    ),
                    Para(basis["relations"][0]["notice"], muted=True),
                )))
            verifier = basis["verification"]
            blocks.append(Box(BoxKind.VERIFICATION if verifier else BoxKind.GAP, "Independent verification", items=(
                Para("Unavailable: " + str(basis["verification_absence_reason"])) if verifier is None else
                Fields((field("Status", verifier["status"], limits),
                        field("Structural blindness", verifier["blindness"], limits),
                        field("Model diversity", verifier["diversity"], limits),
                        field("Existing R6", verifier["existing_r6_passed"], limits))),
            )))
            if basis.get("coverage"):
                blocks.append(Box(BoxKind.GAP, "Audit coverage (not a clean-target assertion)", items=(
                    bullets([f"{row['population']}: emitted {row['emitted']}, omitted {row['omitted']}, "
                             f"unavailable {row['unavailable']}; reason {row['reason']}" for row in basis["coverage"]],
                            limits, chars=limits.text_chars),
                )))

    blocks.append(_next_sec("Proof-of-Concept Compile Check", "poc"))
    poc = dossier["poc"]
    if poc is None:
        compile_status = poc_sum.get("compile_status") or "not_available"
        exec_policy = poc_sum.get("generated_code_execution") or "not_performed_by_policy"
        blocks.append(Box(BoxKind.GAP, "No accepted PoC harness attached", items=(
            Fields((
                field("Compile status", compile_status, limits, mono=True),
                field("Generated code execution", exec_policy, limits, mono=True),
            )),
            Para(poc_sum.get("summary") or "No PoC outcome was available for this finding. The finding is not a runtime reproduction."),
        )))
    else:
        exec_policy = (poc_sum.get("generated_code_execution") if poc_sum else None) or poc.get("execution") or "not_performed_by_policy"
        poc_items: list[Any] = [
            Fields((
                field("Producer status", poc["status"], limits, mono=True),
                field("Compile-only verified", "yes" if poc["status"] == "compile_verified" else "no", limits, mono=True),
                field("Generated code execution", exec_policy, limits, mono=True),
            )),
        ]
        if poc.get("reason"):
            poc_items.append(Para(poc["reason"]))
        if poc.get("description") and poc["description"] != poc.get("reason"):
            poc_items.append(Para(poc["description"]))
        if poc.get("negative_control"):
            poc_items.append(Para(poc["negative_control"], muted=True))
        comp_checks = poc.get("compile_checks") if isinstance(poc.get("compile_checks"), Mapping) else None
        if comp_checks is not None:
            sc_info = comp_checks.get("static_check") if isinstance(comp_checks.get("static_check"), Mapping) else None
            sym_info = comp_checks.get("symbol_check") if isinstance(comp_checks.get("symbol_check"), Mapping) else None
            chk_fields: list[Any] = []
            if sc_info is not None:
                chk_fields.append(
                    field(
                        "Static check",
                        f"{sc_info.get('status') or 'n/a'} (lang={sc_info.get('language') or 'n/a'}, "
                        f"entrypoint={sc_info.get('harness_entrypoint_detected')}, "
                        f"oracle={sc_info.get('oracle_or_control_pattern_detected')})",
                        limits,
                        mono=True,
                    )
                )
            if sym_info is not None:
                resolved_syms = ", ".join(sym_info.get("resolved_by_project") or ()) or "none"
                chk_fields.append(field("Project symbols resolved", resolved_syms, limits, mono=True))
            if chk_fields:
                poc_items.append(Fields(tuple(chk_fields)))
            if comp_checks.get("qualifications"):
                poc_items.extend([
                    Para("Compile check qualifications", muted=True),
                    bullets(comp_checks["qualifications"], limits, chars=limits.text_chars),
                ])
        blocks.append(Box(
            BoxKind.VERIFICATION if poc["status"] == "compile_verified" else BoxKind.GAP,
            poc["notice"],
            chip="COMPILE ONLY",
            items=tuple(poc_items),
        ))
        slim_rep = poc.get("slim_reproducer") if isinstance(poc.get("slim_reproducer"), Mapping) else None
        if slim_rep is not None and (slim_rep.get("one_line_command") or slim_rep.get("preview_excerpt")):
            slim_items: list[Any] = []
            slim_fields: list[Any] = []
            if slim_rep.get("file_name"):
                slim_fields.append(field("Standalone file", slim_rep["file_name"], limits, mono=True))
            if slim_rep.get("entrypoint"):
                slim_fields.append(field("Trigger entrypoint", slim_rep["entrypoint"], limits, mono=True))
            if slim_rep.get("control_entrypoint"):
                slim_fields.append(field("Negative-control entrypoint", slim_rep["control_entrypoint"], limits, mono=True))
            if slim_fields:
                slim_items.append(Fields(tuple(slim_fields)))
            if slim_rep.get("one_line_command"):
                slim_items.append(_code_with_cut(
                    slim_rep["one_line_command"],
                    limits,
                    caption="1-line standalone compile & reproducer command (not executed by policy)",
                    upstream_cut=_first_cut("poc.slim_reproducer.one_line_command"),
                ))
            if slim_rep.get("preview_excerpt"):
                slim_items.append(_code_with_cut(
                    slim_rep["preview_excerpt"],
                    limits,
                    caption="Slim standalone reproducer preview (inert text; never executed)",
                    upstream_cut=_first_cut("poc.slim_reproducer.preview_excerpt"),
                ))
            blocks.append(Box(BoxKind.EVIDENCE, "Slim standalone reproducer", items=tuple(slim_items)))
        if poc["source"] is not None:
            blocks.append(Box(BoxKind.EVIDENCE, "Generated harness source (inert text)", items=(
                _code_with_cut(
                    poc["source"],
                    limits,
                    caption="Untrusted generated source; compiled only, never linked or executed.",
                    upstream_cut=_first_cut("poc.source"),
                ),
            )))

    blocks.append(_next_sec("Remediation Proposal, Diff, and Validation", "remediation"))
    if rem_guide and dossier["remediation"]:
        violated_txt = rem_guide.get("violated_invariant") or "Not recorded."
        corrected_txt = rem_guide.get("corrected_invariant") or "Not recorded."
        rem_items: list[Any] = [
            Fields((
                field("Validation outcome", rem_guide.get("validation_tier") or "not_available", limits, mono=True),
            )),
            Para("Violated invariant", muted=True),
            Para(violated_txt),
            Para("Corrected invariant", muted=True),
            Para(corrected_txt),
        ]
        filtered_steps = [
            step for step in (rem_guide.get("concrete_fix_steps") or ())
            if step != f"Enforce invariant: {corrected_txt}"
        ]
        if filtered_steps:
            rem_items.extend([Para("Implementation guidance", muted=True),
                              bullets(filtered_steps, limits, chars=limits.text_chars)])
        if rem_guide.get("verification_checklist"):
            rem_items.extend([Para("Verification checklist", muted=True),
                              bullets(rem_guide["verification_checklist"], limits, chars=limits.text_chars)])
        blocks.append(Box(BoxKind.VERIFICATION, "Remediation summary and invariant specification", items=tuple(rem_items)))

        # Render the unified diff ONCE (deduplicating identical patch artifacts across Planning and Validation).
        canonical_patch_obj: Mapping[str, Any] | None = None
        for row in dossier["remediation"]:
            if row.get("patch") is not None:
                canonical_patch_obj = row["patch"]
                if row.get("stage") == "Validation":
                    break
        has_truncated_patch_edits = any(
            isinstance(c, Mapping) and str(c.get("field") or "").startswith("remediation.patch.")
            for c in (dossier.get("truncations") or ())
        )
        diff_text = rem_guide.get("proposed_diff") or (
            None if has_truncated_patch_edits else _format_unified_patch_diff(canonical_patch_obj, dossier.get("sources") or ())
        )
        if canonical_patch_obj is not None:
            patch_meta_rows: list[Any] = [
                field("Patch artifact", canonical_patch_obj["artifact"]["path"], limits, mono=True),
                field("Patch SHA-256", canonical_patch_obj["artifact"]["sha256"], limits, mono=True),
            ]
            for pfile in canonical_patch_obj.get("files") or ():
                spans = ", ".join(f"[{e['start']}, {e['end']})" for e in (pfile.get("edits") or ()))
                base_sha = (pfile.get("before_sha256") or "new file (absence_proof)")[:16]
                patch_meta_rows.append(
                    field(f"Target ({pfile['path']})", f"baseline={base_sha} | byte_spans={spans or 'n/a'}", limits, mono=True)
                )
            patch_items: list[Any] = [Fields(tuple(patch_meta_rows))]
            if diff_text:
                patch_items.append(_code_with_cut(
                    diff_text,
                    limits,
                    caption="Bounded unified diff preview (inert, secret-redacted; exact bytes pinned by Patch SHA-256)",
                    upstream_cut=_first_cut("remediation_guide.proposed_diff"),
                ))
            blocks.append(Box(BoxKind.EVIDENCE, "Proposed patch diff", items=tuple(patch_items)))

        # Render full regression_spec (before, after, positive_cases, negative_cases, fixtures, assertions, safety_assertion) once.
        reg_spec: Mapping[str, Any] | None = next(
            (row["regression_spec"] for row in dossier["remediation"] if isinstance(row.get("regression_spec"), Mapping)),
            None,
        )
        fallback_safety = next((row["regression_safety"] for row in dossier["remediation"] if row.get("regression_safety")), "")
        if reg_spec is not None or fallback_safety:
            spec_items: list[Any] = []
            if reg_spec is not None:
                if reg_spec.get("before"):
                    spec_items.extend([Para("Baseline behavior (before patch)", muted=True), Para(reg_spec["before"])])
                if reg_spec.get("after"):
                    spec_items.extend([Para("Patched behavior (after patch)", muted=True), Para(reg_spec["after"])])
                safety_txt = reg_spec.get("safety_assertion") or fallback_safety
                if safety_txt:
                    spec_items.extend([Para("Safety assertion", muted=True), Para(safety_txt)])
                for label, key in (
                    ("Positive cases", "positive_cases"),
                    ("Negative cases", "negative_cases"),
                    ("Test fixtures and isolation", "fixtures"),
                    ("Required assertions", "assertions"),
                ):
                    if reg_spec.get(key):
                        spec_items.extend([Para(label, muted=True), bullets(reg_spec[key], limits, chars=limits.text_chars)])
            else:
                spec_items.extend([Para("Safety assertion", muted=True), Para(fallback_safety)])
            blocks.append(Box(BoxKind.VERIFICATION, "Regression test specification", items=tuple(spec_items)))

    for r_idx, row in enumerate(dossier["remediation"]):
        stage_fields: list[Any] = [field("Status", row["status"], limits, mono=True)]
        if row.get("artifact"):
            stage_fields.append(field("Artifact", f"{row['artifact']['path']} ({row['artifact']['sha256'][:16]})", limits, mono=True))
        if row.get("patch") and row["patch"].get("artifact"):
            stage_fields.append(field("Bound patch SHA-256", row["patch"]["artifact"]["sha256"], limits, mono=True))
        stage_items: list[Any] = [Fields(tuple(stage_fields))]
        if row.get("reason"):
            stage_items.append(Para(row["reason"]))
        details = [
            f"{label}: {text}"
            for label, key in (
                ("Compatibility", "compatibility_effects"),
                ("Residual risk", "residual_risks"),
                ("Scope limitation", "scope_limitations"),
            )
            for text in (row.get(key) or ())
            if text
        ]
        if details:
            stage_items.append(bullets(details, limits, chars=limits.text_chars))
        if row.get("checks"):
            check_rows = [
                (
                    chk["dimension"].replace("_", " "),
                    chk["status"],
                    chk["reason"],
                    (chk["artifact"]["sha256"][:16] if isinstance(chk.get("artifact"), Mapping) and chk["artifact"].get("sha256") else "-"),
                )
                for chk in row["checks"]
            ]
            stage_items.append(table(
                ("Check Dimension", "Disposition", "Assessment", "Receipt SHA-256"),
                check_rows,
                limits,
                widths=(0.20, 0.16, 0.48, 0.16),
                mono=(True, True, False, True),
            ))
        if row.get("notice") and r_idx == len(dossier["remediation"]) - 1:
            stage_items.append(Para(row["notice"], muted=True))
        blocks.append(Box(BoxKind.PROVENANCE, f"Remediation stage: {row['stage']}", items=tuple(stage_items)))

    if not dossier["remediation"]:
        blocks.append(Box(BoxKind.GAP, "No accepted remediation attachment", items=(
            Para("No plan or validation was available. No remediation is claimed."),
        )))

    blocks.append(_next_sec("Attack Chains, Limitations, and Provenance", "provenance"))
    for row in dossier["chains"]:
        blocks.append(Box(BoxKind.EVIDENCE, f"Attack chain: {row['objective']}", items=(
            Fields((field("Chain", row["chain_id"], limits, mono=True), field("Status", row["status"], limits))),
            bullets(row["qualifications"], limits, chars=limits.text_chars),
        )))
    gap_items: list[Any] = []
    if not dossier["chains"]:
        gap_items.append(Para("Attack chains: none recorded; component findings alone do not establish a connected chain.", muted=True))
    gap_items.append(bullets(
        dossier["gaps"] or ["No additional dossier gaps recorded; this is not a clean-target assertion."],
        limits,
        chars=limits.text_chars,
    ))
    if dossier["truncations"]:
        gap_items.append(bullets(
            [f"Bounded truncation ({cut['field']}): {cut['omitted']} more {cut['unit']}, sha256 {cut['sha256']}"
             for cut in dossier["truncations"]],
            limits,
            chars=limits.text_chars,
        ))
    blocks.append(Box(BoxKind.GAP, "Coverage and omissions", items=tuple(gap_items)))

    prov_rows = []
    for key, value in dossier["provenance"].items():
        if isinstance(value, Mapping):
            prov_rows.append((key.replace("_", " "), value.get("path", ""), value.get("sha256", "")))
        elif value is not None:
            prov_rows.append((key.replace("_", " "), "-", value))
    if prov_rows:
        blocks.append(Box(BoxKind.PROVENANCE, "Accepted artifact bindings", items=(
            table(
                ("Artifact", "Run-Relative Path", "SHA-256"),
                prov_rows,
                limits,
                widths=(0.22, 0.42, 0.32),
                mono=(False, True, True),
            ),
        )))

    return Document(
        title="Finding dossier" if dossier["kind"] == "confirmed_finding" else "Proof-of-concept dossier",
        run_id=dossier["run_id"],
        subtitle=dossier["title"],
        status_badge=dossier["state"].upper(),
        status_tone=dossier["state"],
        source_date_epoch=source_date_epoch,
        ledger_head=dossier["provenance"].get("ledger_head_sha256", ""),
        blocks=tuple(blocks),
        named_gaps=tuple(dossier["gaps"]),
        renderer=RENDERER,
    )
