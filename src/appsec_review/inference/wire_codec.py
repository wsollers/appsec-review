"""Lossless Python-local wire compaction and reconstitution at the LLM transport seam.

Holds SHA-256 digests, full typed evidence-reference envelopes, routing-only metadata, and 64-hex
row/obligation/lead/relation IDs in the Python process for the duration of one transport call,
sending compact human-readable labels (`R1..Rn`, `O1..Om`, `E1..Ek`, `X1..Xp`, `L1..Ln`) and paths
over the wire, then reconstituting the exact canonical structures before validation.
"""
from __future__ import annotations

from dataclasses import replace as _dc_replace
import difflib
from itertools import zip_longest
import json
import re
from typing import Any, Mapping, Sequence

from .request import ModelRequest, ReviewModelRequest

_OWASP_TURN_SCHEMA = "appsec-review/owasp-assessment-turn/1"
_OWASP_STAGE_SCHEMA = "appsec-review/owasp-review-stage/1"
_LEAD_TRIAGE_SCHEMA = "appsec-review/lead-triage-result/1"
_LEAD_FIRST_CHECK_SCHEMA = "appsec-review/lead-first-check-result/1"    # the same findings/lead_ids/items envelope
_LEAD_THIRD_LOOK_SCHEMA = "appsec-review/lead-third-look-result/1"      # and here
_REACH_JUDGMENT_SCHEMA = "appsec-review/reach-judgment-result/1"         # and here
_QUICK_LOOK_SCHEMA = "appsec-review/club-quick-look-result/1"            # and here
_WORKER_TURN_SCHEMA = "appsec-review/worker-turn/1"
_POST_BUILD_PROPOSAL_SCHEMA = "appsec-review/build-security-inference-proposal/1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _as_list(value: Any) -> Any:
    """A list as the model meant it: nothing is an empty one, one text is its only member. The validator of the
    answer refuses anything else."""
    return [value] if isinstance(value, str) and value else value or []


def _strip_card_hashes(card: Any) -> Any:
    if not isinstance(card, Mapping):
        return card
    out: dict[str, Any] = {}
    for k, v in card.items():
        if k in {"seed_receipts", "manifest_sha256", "package_sha256", "seed_receipts_sha256", "catalog_sha256"}:
            continue
        if k == "datasets" and isinstance(v, list):
            out[k] = [
                {dk: dv for dk, dv in row.items()
                 if dk not in {"accepted_sha256", "bindings_sha256"} and dv is not None}
                if isinstance(row, Mapping) else row
                for row in v
            ]
        else:
            out[k] = v
    return out


class WireCodec:
    """Per-call Python lookup table reconstituting canonical IDs and typed evidence objects."""

    def __init__(self, schema: str, role: str = "") -> None:
        self.schema = schema
        self.role = role
        self.kind = "generic"
        # OWASP tables
        self.row_to_alias: dict[str, str] = {}
        self.alias_to_row: dict[str, str] = {}
        self.obl_to_alias: dict[tuple[str, str], str] = {}
        self.alias_to_obl: dict[tuple[str, str], tuple[str, str]] = {}  # (row_id, alias_or_oid) -> (oid, subject_id)
        self.ev_to_alias: dict[str, str] = {}
        self.alias_to_ev_id: dict[str, str] = {}
        self.alias_to_ev_ref: dict[str, Mapping[str, Any]] = {}
        self.exp_to_alias: dict[str, str] = {}
        self.alias_to_exp: dict[str, str] = {}
        # Lead triage tables
        self.alias_to_lead: dict[str, str] = {}
        # Remediation tables
        self.alias_to_evrel: dict[str, str] = {}
        self.rem_writer_sources: dict[str, Mapping[str, Any]] = {}
        # Post-build tables (1-to-1 bijection over 64-hex IDs)
        self.id_to_alias: dict[str, str] = {}
        self.alias_to_id: dict[str, str] = {}

    def reconstitute(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(proposal, Mapping):
            return proposal
        if self.kind == "owasp":
            return self._reconstitute_owasp(proposal)
        if self.kind == "lead_triage":
            return self._reconstitute_lead_triage(proposal)
        if self.kind == "remediation_reviewer":
            return self._reconstitute_remediation_reviewer(proposal)
        if self.kind == "remediation_writer":
            return self._reconstitute_remediation_writer(proposal)
        if self.kind == "post_build":
            return self._reconstitute_post_build(proposal)
        return proposal

    def _resolve_row_id(self, raw_rid: Any) -> str:
        s = str(raw_rid or "").strip()
        return self.alias_to_row.get(s, s)

    def _resolve_source_identity(self, raw_sid: Any) -> str:
        s = str(raw_sid or "").strip()
        if s in self.alias_to_exp:
            return self.alias_to_exp[s]
        if s in self.alias_to_ev_ref:
            ref = self.alias_to_ev_ref[s]
            if isinstance(ref.get("source_identity"), str):
                return str(ref["source_identity"])
        return s

    def _resolve_citation_list(self, items: Any) -> list[Any]:
        if not isinstance(items, list):
            return []
        resolved: list[Any] = []
        seen: set[str] = set()
        for item in items:
            if isinstance(item, str):
                key = item.strip()
                ref = self.alias_to_ev_ref.get(key)
                if ref is not None:
                    sig = json.dumps(ref, sort_keys=True)
                    if sig not in seen:
                        seen.add(sig)
                        resolved.append(dict(ref))
                    continue
            elif isinstance(item, Mapping):
                # Support {"id": "E1"} or {"evidence_id": "E1"} or already-full reference dict
                cand_key = str(item.get("id") or item.get("evidence_id") or "").strip()
                if cand_key and cand_key in self.alias_to_ev_ref and "locator" not in item:
                    ref = self.alias_to_ev_ref[cand_key]
                    sig = json.dumps(ref, sort_keys=True)
                    if sig not in seen:
                        seen.add(sig)
                        resolved.append(dict(ref))
                    continue
                resolved.append(item)
        return resolved

    def _reconstitute_owasp(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        out = dict(proposal)
        action = out.get("action")

        if action == "retrieve" and isinstance(out.get("requests"), list):
            reqs = []
            for req in out["requests"]:
                if isinstance(req, str):
                    reqs.append({"source_identity": self._resolve_source_identity(req), "locator": None})
                elif isinstance(req, Mapping):
                    rc = dict(req)
                    rc["source_identity"] = self._resolve_source_identity(rc.get("source_identity"))
                    rc.setdefault("locator", None)
                    reqs.append(rc)
                else:
                    reqs.append(req)
            out["requests"] = reqs
            return out

        if out.get("schema") == _OWASP_STAGE_SCHEMA or action in ("consider", "elaborate", "assess"):
            if action in ("consider", "elaborate"):
                field = "questions" if action == "consider" else "criteria"
                if isinstance(out.get(field), Mapping):
                    out[field] = {self._resolve_row_id(k): v for k, v in out[field].items()}
                if action == "elaborate" and isinstance(out.get("requests"), list):
                    reqs = []
                    for req in out["requests"]:
                        if isinstance(req, str):
                            reqs.append({"source_identity": self._resolve_source_identity(req), "locator": None})
                        elif isinstance(req, Mapping):
                            rc = dict(req)
                            rc["source_identity"] = self._resolve_source_identity(rc.get("source_identity"))
                            rc.setdefault("locator", None)
                            reqs.append(rc)
                        else:
                            reqs.append(req)
                    out["requests"] = reqs
                return out
            if action == "assess" and isinstance(out.get("assessments"), Mapping):
                new_assess: dict[str, Any] = {}
                for raw_r, ob_map in out["assessments"].items():
                    canon_r = self._resolve_row_id(raw_r)
                    if not isinstance(ob_map, Mapping):
                        new_assess[canon_r] = ob_map
                        continue
                    canon_obs: dict[str, Any] = {}
                    for raw_o, ob_val in ob_map.items():
                        oid, _ = self.alias_to_obl.get((canon_r, str(raw_o).strip()), (str(raw_o), ""))
                        if isinstance(ob_val, Mapping):
                            ov = dict(ob_val)
                            if isinstance(ov.get("evidence_ids"), list):
                                ov["evidence_ids"] = [
                                    self.alias_to_ev_id.get(str(eid).strip(), str(eid).strip())
                                    for eid in ov["evidence_ids"]
                                ]
                            canon_obs[oid] = ov
                        else:
                            canon_obs[oid] = ob_val
                    new_assess[canon_r] = canon_obs
                out["assessments"] = new_assess
                return out

        if action == "final" and isinstance(out.get("results"), list):
            canon_rows: list[Any] = []
            for row in out["results"]:
                if not isinstance(row, Mapping):
                    canon_rows.append(row)
                    continue
                canon_r = self._resolve_row_id(row.get("row_id"))
                raw_obs = row.get("obligations")
                if not isinstance(raw_obs, list):
                    canon_rows.append({**row, "row_id": canon_r})
                    continue
                canon_obs_list: list[Any] = []
                for ob in raw_obs:
                    if not isinstance(ob, Mapping):
                        canon_obs_list.append(ob)
                        continue
                    raw_oid = str(ob.get("obligation_id") or "").strip()
                    canon_oid, canon_subj = self.alias_to_obl.get(
                        (canon_r, raw_oid),
                        (raw_oid, str(ob.get("subject_id") or "")),
                    )
                    rebuilt = {
                        "obligation_id": canon_oid,
                        "subject_id": canon_subj or str(ob.get("subject_id") or canon_oid),
                        "outcome": ob.get("outcome"),
                        "rationale": ob.get("rationale"),
                        "supporting": self._resolve_citation_list(ob.get("supporting", [])),
                        "contradictory": self._resolve_citation_list(ob.get("contradictory", [])),
                        "assumptions": _as_list(ob.get("assumptions")),
                        "evidence_requests": _as_list(ob.get("evidence_requests")),
                        "hypotheses": _as_list(ob.get("hypotheses")),
                        "limitations": _as_list(ob.get("limitations")),
                    }
                    canon_obs_list.append(rebuilt)
                canon_rows.append({"row_id": canon_r, "obligations": canon_obs_list})
            out["results"] = canon_rows
        return out

    def _reconstitute_lead_triage(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(proposal.get("items"), list):
            return proposal
        out = dict(proposal)
        items = []
        for it in proposal["items"]:
            if isinstance(it, Mapping) and isinstance(it.get("lead_id"), str):
                raw_lid = it["lead_id"].strip()
                items.append({**it, "lead_id": self.alias_to_lead.get(raw_lid, raw_lid)})
            else:
                items.append(it)
        out["items"] = items
        return out

    def _reconstitute_remediation_writer(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        if proposal.get("action") != "final" or not isinstance(proposal.get("result"), Mapping):
            return proposal
        from appsec_review.jobs.job_remediation_planning.contracts import canonicalize_writer_answer_patch
        rebuilt = canonicalize_writer_answer_patch(proposal["result"], self.rem_writer_sources, self.alias_to_evrel)
        return {**proposal, "result": rebuilt}

    def _reconstitute_remediation_reviewer(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        if proposal.get("action") != "final" or not isinstance(proposal.get("result"), Mapping):
            return proposal
        res = dict(proposal["result"])
        if isinstance(res.get("evidence_ids"), list):
            mapped: list[str] = []
            for item in res["evidence_ids"]:
                s = str(item).strip()
                canon = self.alias_to_evrel.get(s, s)
                if canon not in mapped:
                    mapped.append(canon)
            res["evidence_ids"] = mapped
        return {**proposal, "result": res}

    def _reconstitute_post_build(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        raw_obs = proposal.get("observations")
        if not isinstance(raw_obs, list):
            return proposal
        rebuilt_obs: list[Any] = []
        for obs in raw_obs:
            if not isinstance(obs, Mapping):
                rebuilt_obs.append(obs)
                continue
            item = dict(obs)
            if isinstance(item.get("scope"), str):
                raw_scope = item["scope"].strip()
                item["scope"] = self.alias_to_id.get(raw_scope, item["scope"])
            if isinstance(item.get("evidence_ids"), list):
                item["evidence_ids"] = [
                    self.alias_to_id.get(ev.strip(), ev) if isinstance(ev, str) else ev
                    for ev in item["evidence_ids"]
                ]
            rebuilt_obs.append(item)
        return {**proposal, "observations": rebuilt_obs}


def _valid_line_span(lines: Any) -> list[int] | None:
    if (
        isinstance(lines, (list, tuple))
        and len(lines) == 2
        and type(lines[0]) is int
        and type(lines[1]) is int
        and 1 <= lines[0] <= lines[1]
    ):
        return [lines[0], lines[1]]
    return None


def _owasp_evidence_status(record: Mapping[str, Any]) -> dict[str, Any]:
    ref = record.get("reference") if isinstance(record.get("reference"), Mapping) else record
    loc = ref.get("locator") if isinstance(ref.get("locator"), Mapping) else {}
    src_subj = record.get("source_subject") if isinstance(record.get("source_subject"), Mapping) else {}
    category = str(record.get("category") or ref.get("category") or loc.get("kind") or "evidence")

    redaction_obj = record.get("redaction")
    is_redacted = bool(record.get("redacted")) or (
        isinstance(redaction_obj, Mapping) and bool(redaction_obj.get("applied"))
    )

    lims = record.get("limitations") if isinstance(record.get("limitations"), (list, tuple)) else ()
    is_ambiguous = (
        bool(record.get("ambiguous"))
        or bool(loc.get("ambiguous"))
        or any("ambiguous" in str(gap).lower() for gap in lims)
    )

    is_truncated = bool(record.get("truncated")) or bool(record.get("excerpt_omitted"))
    raw_completeness = str(record.get("completeness") or "").strip().lower()
    if raw_completeness in {"clipped", "incomplete", "truncated", "omitted", "partial"}:
        subj_complete = False
    elif record.get("complete") is False:
        subj_complete = False
    elif src_subj:
        subj_complete = bool(src_subj.get("complete"))
    elif record.get("complete") is True or raw_completeness == "complete":
        subj_complete = True
    else:
        subj_complete = False

    is_complete = (category == "source") and (not is_truncated) and subj_complete
    if is_complete:
        completeness = "complete"
    elif record.get("excerpt_omitted") or raw_completeness == "omitted":
        completeness = "omitted"
    elif bool(record.get("truncated")) or raw_completeness in {"clipped", "truncated"}:
        completeness = "clipped"
    else:
        completeness = raw_completeness or "incomplete"

    decisive_allowed = bool(is_complete and not is_redacted and not is_ambiguous)
    subject_kind = str(src_subj.get("kind") or record.get("subject_kind") or "") or None
    subject_name = str(record.get("subject_name") or record.get("name") or src_subj.get("name") or "") or None
    comp_id = str(record.get("component_id") or ref.get("component_id") or "") or None
    source_identity = str(ref.get("source_identity") or "") or None
    loc_path = str(loc.get("path") or record.get("path") or "") or None
    loc_lines = _valid_line_span(loc.get("lines") if loc else record.get("lines"))
    return {
        "category": category,
        "complete": is_complete,
        "completeness": completeness,
        "truncated": bool(record.get("truncated")),
        "redacted": is_redacted,
        "ambiguous": is_ambiguous,
        "decisive_allowed": decisive_allowed,
        "subject_kind": subject_kind,
        "subject_name": subject_name,
        "component_id": comp_id,
        "source_identity": source_identity,
        "path": loc_path,
        "lines": loc_lines,
    }


_BUILD_MEMBERSHIP_NOTE = (
    "build_membership=not_compiled: no recorded build of this run compiled the file. Weigh it below compiled code, "
    "but it can be built elsewhere: the label alone never shows that code is safe or a control does not apply.")


_OFF_LINE_MARK = "// [not in the reviewed builds]"
_OFF_LINES_NOTE = (
    f"Source lines ending in {_OFF_LINE_MARK} were switched off by the preprocessor in every build of this run. The "
    "mark is not part of the source. Report no weakness that exists only on such lines, and never use them to show "
    "that code is safe: another build may contain them.")

_MAX_CODE_FACTS = 24
_CODE_FACTS_NOTE = (
    "code_facts list what the code graph found in a component, as kind | place | description. They show where to look "
    "and are not evidence: never cite them, and a missing fact shows nothing.")


def _compact_code_facts(records: Any) -> list[str]:
    """A few one-line graph facts, one of each kind in turn, in the order the records came in."""
    by_kind: dict[str, list[str]] = {}
    for record in records if isinstance(records, (list, tuple)) else ():
        if not isinstance(record, Mapping) or not record.get("kind") or not record.get("label"):
            continue
        location = record.get("location")
        place = "-"
        if isinstance(location, Mapping) and location.get("path"):
            line = (location.get("lines") or [None])[0]
            place = f"{location['path']}:{line}" if line else str(location["path"])
        fact = f"{record['kind']} | {place} | {record['label']}"
        facts = by_kind.setdefault(str(record["kind"]), [])
        if fact not in facts:
            facts.append(fact)
    rounds = zip_longest(*by_kind.values())
    return [fact for facts in rounds for fact in facts if fact is not None][:_MAX_CODE_FACTS]


def _with_off_lines_marked(excerpt: str, first_line: int, ranges: Sequence[Sequence[int]]) -> str:
    lines = excerpt.split("\n")
    for first, last in ranges:
        for index in range(max(first - first_line, 0), min(last - first_line + 1, len(lines))):
            text = lines[index].rstrip()
            if text:
                lines[index] = f"{text} {_OFF_LINE_MARK}"
    return "\n".join(lines)


def _compact_owasp_evidence_entry(record: Mapping[str, Any]) -> dict[str, Any]:
    ref = record.get("reference") if isinstance(record.get("reference"), Mapping) else record
    loc = ref.get("locator") if isinstance(ref.get("locator"), Mapping) else {}
    status = _owasp_evidence_status(record)
    entry: dict[str, Any] = {"category": status["category"]}
    if status["path"]:
        entry["path"] = status["path"]
    if status["lines"] is not None:
        entry["lines"] = status["lines"]
    elif loc.get("pointer"):
        entry["pointer"] = loc["pointer"]
    if status["subject_name"]:
        entry["subject"] = status["subject_name"]
    if status["subject_kind"]:
        entry["subject_kind"] = status["subject_kind"]
    if record.get("build_membership"):
        entry["build_membership"] = record["build_membership"]
    entry["complete"] = status["complete"]
    if not status["complete"] or "completeness" in record:
        entry["completeness"] = status["completeness"]
    if status["truncated"]:
        entry["truncated"] = True
    if status["redacted"]:
        entry["redacted"] = True
    if status["ambiguous"]:
        entry["ambiguous"] = True
    entry["decisive_allowed"] = status["decisive_allowed"]
    if "excerpt" in record and record["excerpt"]:
        entry["excerpt"] = record["excerpt"]
        if record.get("switched_off_lines") and loc.get("lines"):
            entry["excerpt"] = _with_off_lines_marked(record["excerpt"], loc["lines"][0],
                                                      record["switched_off_lines"])
    elif record.get("excerpt_omitted"):
        entry["excerpt_omitted"] = True
    return entry


def _has_full_owasp_source_identity(record: Mapping[str, Any]) -> bool:
    ref = record.get("reference")
    if not isinstance(ref, Mapping):
        return False
    if any(not ref.get(k) for k in ("run_id", "target_snapshot", "component_id", "source_identity")):
        return False
    loc = ref.get("locator")
    if not isinstance(loc, Mapping) or loc.get("kind") != "source":
        return False
    sha = loc.get("file_sha256")
    return bool(
        isinstance(loc.get("path"), str)
        and loc["path"]
        and isinstance(sha, str)
        and _HEX64_RE.fullmatch(sha)
        and _valid_line_span(loc.get("lines")) is not None
    )


def _extract_explicit_subject_ids(record: Mapping[str, Any]) -> set[str]:
    ref = record.get("reference") if isinstance(record.get("reference"), Mapping) else {}
    out: set[str] = set()
    for container in (record, ref):
        raw_sid = container.get("subject_id")
        if isinstance(raw_sid, str) and raw_sid.strip():
            out.add(raw_sid.strip())
        raw_sids = container.get("subject_ids")
        if isinstance(raw_sids, (list, tuple, set)):
            for item in raw_sids:
                if isinstance(item, str) and item.strip():
                    out.add(item.strip())
    return out


def _extract_obligation_span(ob: Mapping[str, Any]) -> tuple[str | None, list[int] | None]:
    subj = ob.get("subject") if isinstance(ob.get("subject"), Mapping) else {}
    loc = subj.get("locator") if isinstance(subj.get("locator"), Mapping) else {}
    scope_src = (ob.get("scope") or {}).get("source") if isinstance(ob.get("scope"), Mapping) else {}
    scope_loc = scope_src if isinstance(scope_src, Mapping) else {}
    op_loc = (
        (subj.get("operation") or {}).get("locator")
        if isinstance(subj.get("operation"), Mapping)
        else {}
    )
    op_loc_map = op_loc if isinstance(op_loc, Mapping) else {}

    path = str(ob.get("path") or loc.get("path") or scope_loc.get("path") or "") or None
    spans = [
        sp
        for sp in (
            _valid_line_span(ob.get("lines")),
            _valid_line_span(loc.get("lines")),
            _valid_line_span(scope_loc.get("lines")),
            _valid_line_span(op_loc_map.get("lines")),
        )
        if sp is not None
    ]
    if not spans:
        return path, None
    return path, [min(sp[0] for sp in spans), max(sp[1] for sp in spans)]


def _spans_enclose(outer: list[int] | None, inner: list[int] | None) -> bool:
    if outer is None or inner is None:
        return False
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _spans_overlap(a: list[int] | None, b: list[int] | None) -> bool:
    if a is None or b is None:
        return False
    return max(a[0], b[0]) <= min(a[1], b[1])


def _resolve_owasp_rule_info(
    row: Mapping[str, Any],
    ob: Mapping[str, Any],
) -> tuple[Any, str, str, str]:
    from appsec_review.owasp_workbench.obligations import PROCEDURES, rule_asked

    rule = None
    ctrl = row.get("control")
    row_proc = row.get("procedure") if isinstance(row.get("procedure"), Mapping) else {}
    inner_row_proc = row_proc.get("procedure") if isinstance(row_proc.get("procedure"), Mapping) else {}
    ob_proc = ob.get("procedure")
    ob_proc_map = ob_proc if isinstance(ob_proc, Mapping) else {}

    hint_lang = str(
        ob.get("language")
        or ob_proc_map.get("language")
        or inner_row_proc.get("language")
        or row_proc.get("language")
        or ""
    ).strip()
    if isinstance(ctrl, Mapping):
        try:
            rule = rule_asked(ctrl, ob, languages=(hint_lang,) if hint_lang in {"python", "c-cpp"} else None)
        except ValueError:
            rule = None
        if rule is None:
            cid = str(ctrl.get("id") or ctrl.get("control_id") or "").strip()
            if cid:
                matches = [
                    cand for cand in PROCEDURES
                    if cand.control == cid and (not hint_lang or cand.language == hint_lang)
                ]
                if len(matches) == 1:
                    rule = matches[0]

    recognizer = str(
        (rule.recognizer if rule is not None else "")
        or (ob_proc if isinstance(ob_proc, str) else "")
        or ob_proc_map.get("recognizer")
        or ob.get("recognizer")
        or inner_row_proc.get("recognizer")
        or row_proc.get("recognizer")
        or ""
    ).strip()
    language = str((rule.language if rule is not None else "") or hint_lang or "").strip()
    evidence_mode = str(
        ob.get("evidence_mode")
        or ob_proc_map.get("evidence_mode")
        or row_proc.get("evidence_mode")
        or inner_row_proc.get("evidence_mode")
        or (rule.evidence_mode if rule is not None else "")
        or "static_source"
    ).strip()
    return rule, recognizer, language, evidence_mode


def _classify_owasp_obligation_evidence(
    *,
    ob: Mapping[str, Any],
    canon_subj: str,
    rule: Any,
    recognizer: str,
    language: str,
    evidence_mode: str,
    candidate_ev_ids: list[str],
    raw_ev_by_id: Mapping[str, Mapping[str, Any]],
    ev_status_by_id: Mapping[str, Mapping[str, Any]],
    ev_to_alias: Mapping[str, str],
    admitted_source_identities: set[str],
    linked: Mapping[str, str],
    looked_up: Sequence[str] = (),
) -> tuple[list[str], list[str], list[str], bool]:
    from appsec_review.owasp_workbench.evidence import prerequisite_binding
    from appsec_review.owasp_workbench.obligations import subjects

    ob_ev_set = {str(x) for x in (ob.get("evidence_ids") or ()) if x is not None}
    ob_path, ob_lines = _extract_obligation_span(ob)
    obl_cannot_verify_only = (
        evidence_mode in {"dynamic_runtime", "manual_observation"}
        or ob.get("cannot_verify_only") is True
        or ob.get("required_outcome") == "cannot_verify"
    )
    needs_module_scope = (
        recognizer == "python_http_operation/1"
        or ob.get("requires_external_context") is True
        or ob.get("external_policy") is True
    )

    primary_ev_ids: list[str] = []
    context_ev_ids: list[str] = []

    for ev_id in candidate_ev_ids:
        rec = raw_ev_by_id.get(ev_id)
        status = ev_status_by_id.get(ev_id)
        if rec is None or status is None:
            continue
        explicit_sids = _extract_explicit_subject_ids(rec)
        rec_path = status["path"]
        rec_lines = status["lines"]

        if explicit_sids:
            concerns_primary = bool(canon_subj and canon_subj in explicit_sids)
            concerns_context = concerns_primary
        elif rule is not None and _HEX64_RE.fullmatch(canon_subj) and _has_full_owasp_source_identity(rec):
            rec_sids = subjects(rule, rec)
            concerns_primary = canon_subj in rec_sids
            if concerns_primary:
                concerns_context = True
            elif rec_sids:
                concerns_context = False
            else:
                same_path_overlap = bool(
                    ob_path and rec_path and ob_path == rec_path and _spans_overlap(rec_lines, ob_lines)
                )
                concerns_context = (ev_id in ob_ev_set) or same_path_overlap
        else:
            if ob_path and rec_path and ob_path != rec_path:
                concerns_primary = False
                concerns_context = False
            elif ob_lines is not None and rec_lines is not None:
                concerns_primary = _spans_enclose(rec_lines, ob_lines)
                concerns_context = concerns_primary or _spans_overlap(rec_lines, ob_lines)
            else:
                matched = (ev_id in ob_ev_set) or bool(canon_subj and status["source_identity"] == canon_subj)
                concerns_primary = matched
                concerns_context = matched

        is_primary_decisive = (
            not obl_cannot_verify_only
            and concerns_primary
            and bool(status["decisive_allowed"])
            and (not needs_module_scope or status["subject_kind"] == "module")
        )
        if is_primary_decisive:
            primary_ev_ids.append(ev_id)
        elif concerns_context:
            context_ev_ids.append(ev_id)

    prereq_ev_ids: list[str] = []
    if primary_ev_ids and language == "c-cpp":
        for ev_id in candidate_ev_ids:
            if ev_id in primary_ev_ids:
                continue
            rec = raw_ev_by_id.get(ev_id)
            status = ev_status_by_id.get(ev_id)
            if rec is None or status is None or not status["decisive_allowed"]:
                continue
            src_id = status["source_identity"]
            if admitted_source_identities and (not src_id or src_id not in admitted_source_identities):
                continue
            bound = linked.get(ev_id) == "exact"
            for prim_id in () if bound else primary_ev_ids:
                try:
                    prerequisite_binding(raw_ev_by_id[prim_id], rec)
                    bound = True
                    break
                except (ValueError, KeyError, TypeError):
                    continue
            if bound:
                prereq_ev_ids.append(ev_id)
        if prereq_ev_ids:
            prereq_set = set(prereq_ev_ids)
            context_ev_ids = [eid for eid in context_ev_ids if eid not in prereq_set]
    placed = {*primary_ev_ids, *prereq_ev_ids, *context_ev_ids}
    context_ev_ids.extend(eid for eid in dict.fromkeys((*linked, *looked_up))
                          if eid in raw_ev_by_id and eid not in placed)

    decisive_aliases = [ev_to_alias.get(eid, eid) for eid in [*primary_ev_ids, *prereq_ev_ids]]
    primary_aliases = [ev_to_alias.get(eid, eid) for eid in primary_ev_ids]
    context_aliases = [ev_to_alias.get(eid, eid) for eid in context_ev_ids]
    must_be_cannot_verify = len(primary_aliases) == 0
    return decisive_aliases, context_aliases, primary_aliases, must_be_cannot_verify


def _call_links(row: Any) -> list[Mapping[str, Any]]:
    context = row.get("call_context") if isinstance(row, Mapping) else None
    return list(context["links"]) if isinstance(context, Mapping) else []


def _encode_owasp_packages(
    packages: list[Any],
    *,
    codec: WireCodec,
    has_evidence_table: bool,
    raw_ev_by_id: Mapping[str, Mapping[str, Any]],
    ev_status_by_id: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    exp_counter = 0
    compact_rows: list[dict[str, Any]] = []
    # A record sent only as the caller of one row's function is not evidence for the other rows.
    links_by_row = [_call_links(row) for row in packages]
    linked_only = {link["evidence_id"] for links in links_by_row for link in links}
    for row, links in zip(packages, links_by_row):
        if linked_only and isinstance(row, Mapping):
            linked_only -= ({str(x) for x in (row.get("evidence_ids") or ())}
                            - {link["evidence_id"] for link in links})
            linked_only -= {str(x) for ob in (row.get("proof_obligations") or ()) if isinstance(ob, Mapping)
                            for x in (ob.get("evidence_ids") or ())}
    for r_idx, row in enumerate(packages, start=1):
        if not isinstance(row, Mapping) or "row_id" not in row:
            continue
        canon_rid = str(row["row_id"])
        r_alias = f"R{r_idx}"
        codec.row_to_alias[canon_rid] = r_alias
        codec.alias_to_row[r_alias] = canon_rid
        codec.alias_to_row[canon_rid] = canon_rid

        row_comp_id = (
            str((row.get("component") or {}).get("component_id") or "")
            if isinstance(row.get("component"), Mapping)
            else str(row.get("component") or "")
        ) or None
        row_ev_ids = [str(x) for x in (row.get("evidence_ids") or ()) if x is not None]
        row_links = links_by_row[r_idx - 1]
        admitted_src_ids: set[str] = {str(x) for x in (row.get("expansion_identities") or ()) if x}
        for reid in row_ev_ids:
            st = ev_status_by_id.get(reid)
            if st and st["source_identity"]:
                admitted_src_ids.add(str(st["source_identity"]))

        compact_obs: list[dict[str, Any]] = []
        supported_o_idx = 0
        for ob in row.get("proof_obligations") or ():
            if not isinstance(ob, Mapping) or ob.get("supported") is False:
                continue
            supported_o_idx += 1
            o_alias = f"O{supported_o_idx}"
            canon_oid = str(ob["obligation_id"])
            canon_subj = str(ob.get("subject_id") or "")
            codec.obl_to_alias[(canon_rid, canon_oid)] = o_alias
            codec.alias_to_obl[(canon_rid, o_alias)] = (canon_oid, canon_subj)
            codec.alias_to_obl[(canon_rid, canon_oid)] = (canon_oid, canon_subj)

            ob_subj_map = ob.get("subject") if isinstance(ob.get("subject"), Mapping) else {}
            ob_src_subj = (
                ob_subj_map.get("source_subject")
                if isinstance(ob_subj_map.get("source_subject"), Mapping)
                else {}
            )
            ob_path, ob_lines = _extract_obligation_span(ob)
            subj_name = (
                ob.get("subject_name")
                or ob_subj_map.get("name")
                or (ob.get("subject") if isinstance(ob.get("subject"), str) else None)
            )
            subj_kind = ob.get("subject_kind") or ob_src_subj.get("kind")

            ob_entry: dict[str, Any] = {"obligation_id": o_alias}
            if subj_name is not None:
                ob_entry["subject_name"] = subj_name
            else:
                tail = canon_oid.split(":", 1)[1] if ":" in canon_oid else canon_subj[:24]
                ob_entry["subject"] = tail
            if subj_kind is not None:
                ob_entry["subject_kind"] = subj_kind
            if ob_path is not None:
                ob_entry["path"] = ob_path
            if ob_lines is not None:
                ob_entry["lines"] = ob_lines
            if isinstance(ob_subj_map.get("sites"), Mapping):
                sites_map = ob_subj_map["sites"]
                ob_entry["sites"] = {
                    sk: sites_map[sk]
                    for sk in ("recognised_lines", "entry_lines", "query_lines", "messages", "partner_messages",
                               "queued_values")
                    if sk in sites_map
                }

            rule, recognizer, language, evidence_mode = _resolve_owasp_rule_info(row, ob)
            if isinstance(ob.get("procedure"), str) and ob["procedure"].strip():
                ob_entry["procedure"] = ob["procedure"].strip()
            elif isinstance(ob.get("procedure"), Mapping):
                proc_sub = {
                    pk: ob["procedure"][pk]
                    for pk in ("recognizer", "language", "evidence_mode", "invariant")
                    if pk in ob["procedure"]
                }
                if proc_sub:
                    ob_entry["procedure"] = proc_sub
            elif recognizer:
                ob_entry["procedure"] = recognizer

            # The row's procedure carries these unless its obligations have procedures of several languages.
            for pk in ("caller_dependence", "prerequisites", "criteria"):
                if pk in ob:
                    ob_entry[pk] = ob[pk]

            for qk in ("question", "requirement", "description"):
                if isinstance(ob.get(qk), str) and ob[qk].strip():
                    ob_entry[qk] = ob[qk].strip()[:400]

            if isinstance(ob.get("evidence_ids"), list):
                ob_entry["evidence_ids"] = [codec.ev_to_alias.get(str(x), str(x)) for x in ob["evidence_ids"]]

            if (
                has_evidence_table
                or evidence_mode in {"dynamic_runtime", "manual_observation"}
                or ob.get("cannot_verify_only") is True
                or ob.get("required_outcome") == "cannot_verify"
            ):
                cand_ids: list[str] = []
                seen_cand: set[str] = set()
                for cid_src in (
                    *(str(x) for x in (ob.get("evidence_ids") or ()) if x is not None),
                    *row_ev_ids,
                    *(
                        eid
                        for eid, st in ev_status_by_id.items()
                        if (row_comp_id is None or st["component_id"] is None or st["component_id"] == row_comp_id)
                        and eid not in linked_only
                    ),
                ):
                    if cid_src not in seen_cand and cid_src in raw_ev_by_id:
                        seen_cand.add(cid_src)
                        cand_ids.append(cid_src)

                decisive_ids, context_ids, primary_ids, must_cv = _classify_owasp_obligation_evidence(
                    ob=ob,
                    canon_subj=canon_subj,
                    rule=rule,
                    recognizer=recognizer,
                    language=language,
                    evidence_mode=evidence_mode,
                    candidate_ev_ids=cand_ids,
                    raw_ev_by_id=raw_ev_by_id,
                    ev_status_by_id=ev_status_by_id,
                    ev_to_alias=codec.ev_to_alias,
                    admitted_source_identities=admitted_src_ids,
                    linked={link["evidence_id"]: link["match"] for link in row_links
                            if link["primary_evidence_id"] in (ob.get("evidence_ids") or ())},
                    looked_up=[eid for eid in row_ev_ids if raw_ev_by_id.get(eid, {}).get("looked_up")],
                )
                ob_entry["decisive_evidence_ids"] = decisive_ids
                ob_entry["context_only_evidence_ids"] = context_ids
                if len(decisive_ids) > len(primary_ids) > 0:
                    ob_entry["primary_evidence_ids"] = primary_ids
                if must_cv:
                    ob_entry["allowed_outcomes"] = ["cannot_verify"]

            compact_obs.append(ob_entry)

        exp_aliases: list[str] = []
        for xid in row.get("expansion_identities") or ():
            xs = str(xid)
            if xs not in codec.exp_to_alias:
                exp_counter += 1
                xa = f"X{exp_counter}"
                codec.exp_to_alias[xs] = xa
                codec.alias_to_exp[xa] = xs
                codec.alias_to_exp[xs] = xs
            exp_aliases.append(codec.exp_to_alias[xs])

        crow: dict[str, Any] = {
            "row_id": r_alias,
            "component_id": row_comp_id,
            "control": row.get("control"),
            "required_obligation_ids": [ob_item["obligation_id"] for ob_item in compact_obs],
            "proof_obligations": compact_obs,
        }
        if isinstance(row.get("evidence_ids"), list):
            crow["evidence_ids"] = [codec.ev_to_alias.get(str(x), str(x)) for x in row["evidence_ids"]]
        if isinstance(row.get("procedure"), Mapping) and row["procedure"]:
            proc = row["procedure"]
            inner_proc = proc.get("procedure") if isinstance(proc.get("procedure"), Mapping) else {}
            cproc: dict[str, Any] = {
                pk: proc[pk]
                for pk in (
                    "invariant",
                    "caller_dependence",
                    "prerequisites",
                    "criteria",
                    "required_categories",
                    "evidence_mode",
                    "insufficient",
                )
                if pk in proc
            }
            if inner_proc.get("recognizer"):
                cproc["recognizer"] = inner_proc["recognizer"]
            if inner_proc.get("language"):
                cproc["language"] = inner_proc["language"]
            crow["procedure"] = cproc
        if exp_aliases:
            crow["expansion_identities"] = exp_aliases[:24]
        if row.get("call_context"):
            crow["call_context"] = {**row["call_context"], "links": [
                {**link, **{key: codec.ev_to_alias.get(link[key], link[key])
                            for key in ("evidence_id", "primary_evidence_id")}} for link in row_links]}
            for key in ("unknown", "context"):
                if row["call_context"].get(key):
                    crow["call_context"][key] = [
                        {**item, "primary_evidence_ids": [codec.ev_to_alias.get(identity, identity)
                                                          for identity in item["primary_evidence_ids"]]}
                        for item in row["call_context"][key]]
        compact_rows.append(crow)
    return compact_rows


def _encode_owasp_prompt(prompt: dict[str, Any], codec: WireCodec) -> dict[str, Any]:
    codec.kind = "owasp"
    ti = dict(prompt.get("task_input") or {})
    has_evidence_table = isinstance(ti.get("evidence"), Mapping)

    # 1. Register & compact shared evidence records -> E1..Ek, plus pre-register transcript evidence -> E_{k+1}..
    raw_ev_by_id: dict[str, Mapping[str, Any]] = {}
    ev_status_by_id: dict[str, Mapping[str, Any]] = {}
    raw_ev = ti.get("evidence")
    compact_ev: dict[str, Any] = {}
    if isinstance(raw_ev, Mapping):
        for idx, (ev_id, rec) in enumerate(raw_ev.items(), start=1):
            if not isinstance(rec, Mapping):
                continue
            alias = f"E{idx}"
            ev_id_s = str(ev_id)
            codec.ev_to_alias[ev_id_s] = alias
            codec.alias_to_ev_id[alias] = ev_id_s
            codec.alias_to_ev_id[ev_id_s] = ev_id_s
            ref = rec.get("reference") if isinstance(rec.get("reference"), Mapping) else rec
            codec.alias_to_ev_ref[alias] = ref
            codec.alias_to_ev_ref[ev_id_s] = ref
            raw_ev_by_id[ev_id_s] = rec
            ev_status_by_id[ev_id_s] = _owasp_evidence_status(rec)
            compact_ev[alias] = _compact_owasp_evidence_entry(rec)
        ti["evidence"] = compact_ev
        if any(entry.get("build_membership") == "not_compiled" for entry in compact_ev.values()):
            ti["build_membership_note"] = _BUILD_MEMBERSHIP_NOTE
        if any(_OFF_LINE_MARK in str(entry.get("excerpt")) for entry in compact_ev.values()):
            ti["switched_off_note"] = _OFF_LINES_NOTE

    next_ev_idx = len(codec.ev_to_alias)
    for t_idx, turn_item in enumerate(prompt.get("transcript") or ()):
        if not isinstance(turn_item, Mapping):
            continue
        for list_key in ("evidence", "reads"):
            if list_key == "reads" and turn_item.get("action") != "gather_evidence":
                continue
            items = turn_item.get(list_key)
            if not isinstance(items, list):
                continue
            for item_idx, resp in enumerate(items):
                if isinstance(resp, Mapping) and isinstance(resp.get("reference"), Mapping):
                    ev_id_s = str(resp.get("evidence_id") or f"gathered_{t_idx}_{list_key}_{item_idx}")
                    if ev_id_s not in codec.ev_to_alias:
                        next_ev_idx += 1
                        alias = f"E{next_ev_idx}"
                        codec.ev_to_alias[ev_id_s] = alias
                        codec.alias_to_ev_id[alias] = ev_id_s
                        codec.alias_to_ev_id[ev_id_s] = ev_id_s
                        codec.alias_to_ev_ref[alias] = resp["reference"]
                        codec.alias_to_ev_ref[ev_id_s] = resp["reference"]
                    if ev_id_s not in raw_ev_by_id or ("excerpt" in resp and "excerpt" not in raw_ev_by_id[ev_id_s]):
                        raw_ev_by_id[ev_id_s] = resp
                        ev_status_by_id[ev_id_s] = _owasp_evidence_status(resp)

    # 2. Strip 211KB routing_context / graph_context / limitations / retrieval_manifest bloat; only the
    # classifying tags and a few one-line graph facts of each component stay.
    ti.pop("retrieval_manifest", None)
    if isinstance(ti.get("components"), Mapping):
        comp_out: dict[str, Any] = {}
        for cid, cval in ti["components"].items():
            if not isinstance(cval, Mapping):
                comp_out[str(cid)] = cval
                continue
            tags = sorted({
                str(r.get("tag") or r.get("name"))
                for r in (cval.get("routing_context") or ())
                if isinstance(r, Mapping) and r.get("classifies_component") and (r.get("tag") or r.get("name"))
            })
            comp_out[str(cid)] = {
                "roles": cval.get("roles", []),
                "classifying_tags": tags[:24],
            }
            facts = _compact_code_facts(cval.get("graph_context"))
            if facts:
                comp_out[str(cid)]["code_facts"] = facts
                ti["code_facts_note"] = _CODE_FACTS_NOTE
        ti["components"] = comp_out

    # 3. Compact packages / rows -> R1..Rn, obligations -> O1..Om, expansion_identities -> X1..Xp
    if isinstance(ti.get("packages"), list):
        ti["packages"] = _encode_owasp_packages(
            ti["packages"],
            codec=codec,
            has_evidence_table=has_evidence_table,
            raw_ev_by_id=raw_ev_by_id,
            ev_status_by_id=ev_status_by_id,
        )

        if paths := {codec.exp_to_alias[identity]: path for identity, path in (ti.get("expansion_paths") or {}).items()
                     if identity in codec.exp_to_alias}:
            ti["expansion_paths"] = paths

    # 4. Compact transcript (gathered evidence & staged products) using registered E-aliases!
    new_transcript: list[Any] = []
    for t_idx, turn_item in enumerate(prompt.get("transcript") or ()):
        if not isinstance(turn_item, Mapping):
            new_transcript.append(turn_item)
            continue
        tcopy = dict(turn_item)
        if isinstance(tcopy.get("evidence"), list):
            comp_ev_list = []
            for item_idx, resp in enumerate(tcopy["evidence"]):
                if isinstance(resp, Mapping) and isinstance(resp.get("reference"), Mapping):
                    ev_id_s = str(resp.get("evidence_id") or f"gathered_{t_idx}_evidence_{item_idx}")
                    comp_ev_list.append({"id": codec.ev_to_alias[ev_id_s], **_compact_owasp_evidence_entry(resp)})
                else:
                    comp_ev_list.append(resp)
            tcopy["evidence"] = comp_ev_list
        if tcopy.get("action") == "gather_evidence" and isinstance(tcopy.get("reads"), list):
            comp_reads = []
            for item_idx, rd in enumerate(tcopy["reads"]):
                if isinstance(rd, Mapping) and isinstance(rd.get("reference"), Mapping):
                    ev_id_s = str(rd.get("evidence_id") or f"gathered_{t_idx}_reads_{item_idx}")
                    comp_reads.append({"id": codec.ev_to_alias[ev_id_s], **_compact_owasp_evidence_entry(rd)})
                else:
                    comp_reads.append(rd)
            tcopy["reads"] = comp_reads
            if isinstance(tcopy.get("evidence_ids"), Mapping):
                tcopy["evidence_ids"] = {
                    codec.row_to_alias.get(str(rk), str(rk)): [codec.ev_to_alias.get(str(x), str(x)) for x in rv]
                    for rk, rv in tcopy["evidence_ids"].items()
                }
        for stage_dict_key in ("questions", "criteria", "scope"):
            if isinstance(tcopy.get(stage_dict_key), Mapping):
                remapped_s = {}
                for rk, rv in tcopy[stage_dict_key].items():
                    r_al = codec.row_to_alias.get(str(rk), str(rk))
                    if stage_dict_key == "scope" and isinstance(rv, list):
                        remapped_s[r_al] = [codec.obl_to_alias.get((str(rk), str(ox)), str(ox)) for ox in rv]
                    else:
                        remapped_s[r_al] = rv
                tcopy[stage_dict_key] = remapped_s
        if isinstance(tcopy.get("assessments"), Mapping):
            remapped_a = {}
            for rk, obm in tcopy["assessments"].items():
                r_al = codec.row_to_alias.get(str(rk), str(rk))
                if isinstance(obm, Mapping):
                    remapped_a[r_al] = {
                        codec.obl_to_alias.get((str(rk), str(ok)), str(ok)): (
                            {**ov, "evidence_ids": [codec.ev_to_alias.get(str(x), str(x)) for x in ov.get("evidence_ids", ())]}
                            if isinstance(ov, Mapping) else ov
                        )
                        for ok, ov in obm.items()
                    }
                else:
                    remapped_a[r_al] = obm
            tcopy["assessments"] = remapped_a
        new_transcript.append(tcopy)
    prompt["transcript"] = new_transcript

    # 5. Rewrite contract scope & citation instructions to use R1..Rn, O1..Om, E1..Ek!
    if isinstance(ti.get("contract"), Mapping):
        contract = dict(ti["contract"])
        for scope_key in ("expected_supported_obligations", "scope"):
            if isinstance(contract.get(scope_key), Mapping):
                contract[scope_key] = {
                    codec.row_to_alias.get(str(rk), str(rk)): [
                        codec.obl_to_alias.get((str(rk), str(ox)), str(ox)) for ox in rv
                    ]
                    for rk, rv in contract[scope_key].items()
                }
        if "citation" in contract:
            contract["citation"] = (
                "Cite short evidence labels ONLY from each obligation's decisive_evidence_ids "
                '(for example ["E1"]) in supporting (for "satisfied" or "not_applicable") or contradictory (for "not_satisfied"); '
                'for "cannot_verify", keep supporting=[] and contradictory=[]. '
                "Do NOT copy excerpt text or hashes ? Python reconstitutes full typed references automatically."
            )
        if isinstance(contract.get("final"), Mapping):
            contract["final"] = {
                "schema": _OWASP_TURN_SCHEMA,
                "action": "final",
                "results": [{
                    "row_id": "R1",
                    "obligations": [{
                        "obligation_id": "O1",
                        "outcome": "satisfied|not_satisfied|not_applicable|cannot_verify",
                        "rationale": "concise 1-2 sentence finding (<=300 chars) grounded in decisive_evidence_ids",
                        "supporting": ["E1"],
                        "contradictory": [],
                        "assumptions": [],
                        "evidence_requests": [],
                        "hypotheses": [],
                        "limitations": [],
                    }],
                }],
            }
        if isinstance(contract.get("retrieve"), Mapping):
            contract["retrieve"] = {
                "schema": _OWASP_TURN_SCHEMA,
                "action": "retrieve",
                "requests": [{"source_identity": "X1", "locator": None}],
            }
        ti["contract"] = contract

    ti["wire_protocol_note"] = (
        "1) Every row R1..Rn in final results MUST include an obligation entry for EVERY ID in "
        "required_obligation_ids (O1..Om) exactly once. "
        '2) If an obligation lists allowed_outcomes=["cannot_verify"] or has empty decisive_evidence_ids, '
        'its outcome MUST be "cannot_verify" with supporting=[] and contradictory=[] '
        '(do NOT claim "satisfied", "not_satisfied" or "not_applicable" on incomplete, clipped, redacted, ambiguous, '
        "or unresolved-external-policy evidence). "
        '3) For "satisfied", "not_satisfied" or "not_applicable", cite ONLY IDs from that obligation\'s decisive_evidence_ids '
        "(and include at least one ID from primary_evidence_ids when listed), keeping assumptions=[] and "
        "evidence_requests=[]. "
        "4) Keep each rationale concise (1-2 sentences, <= 300 chars) so multi-obligation rows finish "
        "well below token limits."
    )

    prompt["task_input"] = ti
    return prompt

def _encode_lead_triage_prompt(prompt: dict[str, Any], codec: WireCodec) -> dict[str, Any]:
    codec.kind = "lead_triage"
    ti = dict(prompt.get("task_input") or {})
    findings = ti.get("findings")
    if isinstance(findings, list):
        compact_f = []
        alias_ids = []
        for idx, item in enumerate(findings, start=1):
            if not isinstance(item, Mapping) or "lead_id" not in item:
                compact_f.append(item)
                continue
            lid = str(item["lead_id"])
            al = f"L{idx}"
            codec.alias_to_lead[al] = lid
            codec.alias_to_lead[lid] = lid
            alias_ids.append(al)
            compact_f.append({
                k: v for k, v in {**item, "lead_id": al}.items()
                if k not in {"file_sha256", "rule_sha256", "fingerprint"}
            })
        ti["findings"] = compact_f
        if isinstance(ti.get("answer"), Mapping):
            ti["answer"] = {**ti["answer"], "lead_ids": alias_ids}
    prompt["task_input"] = ti
    return prompt


def _encode_remediation_reviewer_prompt(prompt: dict[str, Any], codec: WireCodec) -> dict[str, Any]:
    codec.kind = "remediation_reviewer"
    ti = dict(prompt.get("task_input") or {})
    task = dict(ti.get("task") or {})
    ev_list = task.get("accepted_evidence")
    if isinstance(ev_list, list):
        comp_ev = []
        alias_list = []
        for idx, rel in enumerate(ev_list, start=1):
            if not isinstance(rel, Mapping) or "relation_id" not in rel:
                comp_ev.append(rel)
                continue
            rid = str(rel["relation_id"])
            al = f"E{idx}"
            codec.alias_to_evrel[al] = rid
            codec.alias_to_evrel[rid] = rid
            alias_list.append(al)
            comp_ev.append({
                "id": al,
                "predicate": rel.get("predicate"),
                "kind": rel.get("kind"),
                "locator": str(rel.get("locator") or "").split("@", 1)[0],
            })
        task["accepted_evidence"] = comp_ev
        if isinstance(task.get("accepted_finding"), Mapping):
            task["accepted_finding"] = {
                "title": task["accepted_finding"].get("title"),
                "direct_evidence": alias_list,
            }
    # Replace raw byte-offset patch + full un-numbered file dump with clean unified diff!
    src_map = {
        str(f["path"]): str(f.get("text") or "")
        for f in (task.get("source_files") or ())
        if isinstance(f, Mapping) and "path" in f
    }
    patch_doc = task.get("patch")
    if isinstance(patch_doc, Mapping) and isinstance(patch_doc.get("files"), list) and src_map:
        diffs: list[str] = []
        for pf in patch_doc["files"]:
            if not isinstance(pf, Mapping):
                continue
            pname = str(pf.get("path") or "")
            before = src_map.get(pname, "")
            data = before.encode("utf-8")
            ok = True
            for ed in reversed(pf.get("edits") or ()):
                if isinstance(ed, Mapping) and type(ed.get("start")) is int and type(ed.get("end")) is int:
                    st, en = ed["start"], ed["end"]
                    if 0 <= st <= en <= len(data):
                        data = data[:st] + str(ed.get("new") or "").encode("utf-8") + data[en:]
                    else:
                        ok = False
            if ok:
                after = data.decode("utf-8", "replace")
                diffs.append("".join(difflib.unified_diff(
                    before.splitlines(keepends=True),
                    after.splitlines(keepends=True),
                    fromfile=f"a/{pname}",
                    tofile=f"b/{pname}",
                    n=8,
                )))
        if diffs:
            task["unified_diff"] = "\n".join(diffs)
            task.pop("patch", None)
            # Keep bounded numbered source files (<=180 lines) without sha256 noise
            task["source_files"] = [
                {
                    "path": p,
                    "numbered_lines": "".join(f"{i:4d}| {ln}" for i, ln in enumerate(txt.splitlines(keepends=True)[:220], start=1)),
                }
                for p, txt in src_map.items()
            ]
    ti["task"] = task
    prompt["task_input"] = ti
    return prompt


def _encode_post_build_summary(summary: Mapping[str, Any], codec: WireCodec) -> dict[str, Any]:
    codec.kind = "post_build"
    counts: dict[str, int] = {"A": 0, "CU": 0, "B": 0, "S": 0}

    def _register(raw_val: Any, prefix: str) -> Any:
        if isinstance(raw_val, str):
            stripped = raw_val.strip()
            if _HEX64_RE.fullmatch(stripped):
                alias = codec.id_to_alias.get(stripped)
                if alias is None:
                    counts[prefix] += 1
                    alias = f"{prefix}{counts[prefix]}"
                    codec.id_to_alias[stripped] = alias
                    codec.alias_to_id[alias] = stripped
                return alias
        return raw_val

    raw_actions = summary.get("actions")
    if isinstance(raw_actions, list):
        for act in raw_actions:
            if isinstance(act, Mapping):
                _register(act.get("build_action_id"), "A")
                _register(act.get("compile_unit_id"), "CU")

    raw_artifacts = summary.get("artifacts")
    if isinstance(raw_artifacts, list):
        for art in raw_artifacts:
            if isinstance(art, Mapping):
                _register(art.get("artifact_id"), "B")
                _register(art.get("sha256"), "S")

    out: dict[str, Any] = {
        k: v
        for k, v in summary.items()
        if k not in {"guidance_bundle_sha256", "artifact_admission"}
    }

    if isinstance(raw_actions, list):
        compact_actions: list[Any] = []
        for act in raw_actions:
            if not isinstance(act, Mapping):
                compact_actions.append(act)
                continue
            acopy = {k: v for k, v in act.items() if k != "output_hashes"}
            if "build_action_id" in acopy and acopy["build_action_id"] is not None:
                acopy["build_action_id"] = _register(acopy["build_action_id"], "A")
            if "compile_unit_id" in acopy and acopy["compile_unit_id"] is not None:
                acopy["compile_unit_id"] = _register(acopy["compile_unit_id"], "CU")
            if isinstance(acopy.get("linked_artifact_ids"), (list, tuple)):
                acopy["linked_artifact_ids"] = [
                    _register(aid, "B") for aid in acopy["linked_artifact_ids"]
                ]
            if isinstance(acopy.get("input_artifact_ids"), (list, tuple)):
                acopy["input_artifact_ids"] = [
                    _register(aid, "B") for aid in acopy["input_artifact_ids"]
                ]
            if isinstance(acopy.get("discovered_inputs"), list):
                acopy["discovered_inputs"] = [
                    {dk: dv for dk, dv in di.items() if dk != "sha256"}
                    if isinstance(di, Mapping) else di
                    for di in acopy["discovered_inputs"]
                ]
            compact_actions.append(acopy)
        out["actions"] = compact_actions

    if isinstance(raw_artifacts, list):
        compact_artifacts: list[Any] = []
        for art in raw_artifacts:
            if not isinstance(art, Mapping):
                compact_artifacts.append(art)
                continue
            rcopy = dict(art)
            if "artifact_id" in rcopy and rcopy["artifact_id"] is not None:
                rcopy["artifact_id"] = _register(rcopy["artifact_id"], "B")
            if "sha256" in rcopy and rcopy["sha256"] is not None:
                rcopy["sha256"] = _register(rcopy["sha256"], "S")
            compact_artifacts.append(rcopy)
        out["artifacts"] = compact_artifacts

    raw_checks = summary.get("deterministic_results")
    if isinstance(raw_checks, list):
        compact_checks: list[Any] = []
        for chk in raw_checks:
            if not isinstance(chk, Mapping):
                compact_checks.append(chk)
                continue
            ccopy = dict(chk)
            if "scope" in ccopy and ccopy["scope"] is not None:
                ccopy["scope"] = _register(ccopy["scope"], "S")
            if isinstance(ccopy.get("evidence"), (list, tuple)):
                ccopy["evidence"] = [_register(ev, "S") for ev in ccopy["evidence"]]
            compact_checks.append(ccopy)
        out["deterministic_results"] = compact_checks

    raw_dissection = out.get("peelf_binary_dissection")
    if isinstance(raw_dissection, Mapping) and isinstance(raw_dissection.get("binaries"), list):
        out["peelf_binary_dissection"] = {
            **raw_dissection,
            "binaries": [
                {
                    **bitem,
                    **({"artifact_id": _register(bitem["artifact_id"], "B")} if bitem.get("artifact_id") is not None else {}),
                    **({"sha256": _register(bitem["sha256"], "S")} if bitem.get("sha256") is not None else {}),
                }
                if isinstance(bitem, Mapping) else bitem
                for bitem in raw_dissection["binaries"]
            ],
        }

    out["wire_id_note"] = (
        "IDs in actions, artifacts, and deterministic_results use compact wire aliases "
        "(A* = build_action_id, CU* = compile_unit_id, B* = artifact_id, S* = sha256). "
        "Cite these exact A*/CU*/B*/S* aliases in observations[*].scope and observations[*].evidence_ids; "
        "Python reconstitutes canonical 64-hex IDs automatically."
    )
    return out


def encode_request_for_wire(
    request: ModelRequest | ReviewModelRequest,
) -> tuple[ModelRequest | ReviewModelRequest, WireCodec]:
    """Return a wire-compacted request (preserving sealed cards & prefix order) + Python reconstitution codec."""
    if isinstance(request, ModelRequest):
        codec = WireCodec(request.schema, request.role)
        summary = request.summary
        if isinstance(summary, Mapping) and (
            request.role == "build_security_assessor"
            or request.schema == _POST_BUILD_PROPOSAL_SCHEMA
        ):
            new_summary = _encode_post_build_summary(summary, codec)
            return _dc_replace(request, summary=new_summary), codec
        if isinstance(summary, Mapping) and isinstance(summary.get("evidence_inventory"), list):
            if any(isinstance(item, Mapping) and "sha256" in item for item in summary["evidence_inventory"]):
                new_summary = {
                    **summary,
                    "evidence_inventory": [
                        {k: v for k, v in item.items() if k != "sha256"} if isinstance(item, Mapping) else item
                        for item in summary["evidence_inventory"]
                    ],
                }
                return _dc_replace(request, summary=new_summary), codec
        return request, codec

    codec = WireCodec(request.schema, request.role)
    holder = {"task_input": dict(request.task_input), "transcript": [dict(t) for t in request.transcript]}
    if request.schema in {_OWASP_TURN_SCHEMA, _OWASP_STAGE_SCHEMA}:
        holder = _encode_owasp_prompt(holder, codec)
    elif request.schema in {_LEAD_TRIAGE_SCHEMA, _LEAD_FIRST_CHECK_SCHEMA, _LEAD_THIRD_LOOK_SCHEMA, _REACH_JUDGMENT_SCHEMA,
                            _QUICK_LOOK_SCHEMA}:
        holder = _encode_lead_triage_prompt(holder, codec)
    elif request.role == "remediation_reviewer":
        holder = _encode_remediation_reviewer_prompt(holder, codec)
    elif request.role == "remediation_writer":
        ti = dict(holder["task_input"])
        raw_task = ti.get("task")
        if isinstance(raw_task, Mapping) and raw_task.get("kind") == "remediation_proposal":
            from appsec_review.jobs.job_remediation_planning.contracts import build_model_facing_writer_task
            codec.kind = "remediation_writer"
            codec.rem_writer_sources = {
                str(f["path"]): f for f in (raw_task.get("source_files") or ())
                if isinstance(f, Mapping) and "path" in f
            }
            compact_task, ev_map = build_model_facing_writer_task(raw_task)
            codec.alias_to_evrel.update(ev_map)
            ti["task"] = compact_task
            holder["task_input"] = ti
    else:
        return request, codec

    wire_req = _dc_replace(
        request,
        task_input=holder["task_input"],
        transcript=tuple(holder["transcript"]),
    )
    return wire_req, codec
