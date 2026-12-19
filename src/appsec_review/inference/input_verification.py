"""Input shape verification and deterministic input remediation for LLM calls and handoffs.

Validates structured inputs before LLM dispatch and before schema-validated publication boundaries
(`poc_candidates`, `build_handoff`, `dossiers`). Remediable shape defects (unnormalized enum casing
or whitespace, duplicate items where `uniqueItems: true`, over-length strings exceeding field caps,
non-JSON container types) are deterministically remedied with a recorded telemetry event or
`producer-gap/1` rather than faulting an entire multi-hour run.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
import json
import math
from pathlib import Path, PurePath
import re
from typing import Any

from appsec_review.storage import canonical_json

_VALID_REASONING = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"})
_POC_CLAIM_ID = re.compile(r"^claim-[0-9a-f]{64}$")
_POC_FINDING_ID = re.compile(r"^finding-[0-9a-f]{64}$")
_POC_PACKAGE_ID = re.compile(r"^[a-z][a-z0-9_]*-[0-9a-f]{64}$")
_POC_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_POC_EVREL = re.compile(r"^evrel-[0-9a-f]{64}$")
_POC_ENTITY = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")
_HANDOFF_POC_VERDICTS = frozenset({"red_correct", "partly", "unresolved", "not_convened"})
_POC_STATES = frozenset({"confirmed", "supported"})
_POC_TEXT_LIMIT = 240
_POC_LIST_LIMITS = {"entry": 8, "path": 16, "trigger": 8, "preconditions": 8, "unknowns": 8}
_TRIGGER_KEYS = ("constraint", "field", "where", "why")


def _clean_utf8(text: str) -> tuple[str, bool]:
    try:
        text.encode("utf-8")
        return text, False
    except UnicodeEncodeError:
        cleaned = text.encode("utf-8", "replace").decode("utf-8")
        return cleaned, True


def _remediate_json_tree(value: Any, path: str, remediations: list[str]) -> tuple[Any, bool]:
    """Ensure finite, canonical JSON-serializable structure without mutating already-valid values."""
    if value is None or isinstance(value, bool) or type(value) is int:
        return value, False
    if isinstance(value, float):
        if not math.isfinite(value):
            remediations.append(f"{path}: replaced non-finite float with null")
            return None, True
        return value, False
    if isinstance(value, str):
        cleaned, changed = _clean_utf8(value)
        if changed:
            remediations.append(f"{path}: replaced invalid UTF-8 surrogate codepoints")
        return cleaned, changed
    if isinstance(value, PurePath):
        remediations.append(f"{path}: converted Path to POSIX string")
        return value.as_posix(), True
    if isinstance(value, (set, frozenset)):
        remediations.append(f"{path}: converted set to sorted list")
        items = [_remediate_json_tree(item, f"{path}[]", remediations)[0] for item in value]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str)), True
    if isinstance(value, (list, tuple)):
        changed_any = False
        out_list: list[Any] = []
        for idx, item in enumerate(value):
            fixed, ch = _remediate_json_tree(item, f"{path}[{idx}]", remediations)
            out_list.append(fixed)
            changed_any = changed_any or ch
        if not changed_any:
            return value, False
        return (tuple(out_list) if isinstance(value, tuple) else out_list), True
    if isinstance(value, Mapping):
        changed_any = False
        out_dict: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            k_str = raw_k if isinstance(raw_k, str) else str(raw_k)
            k_clean, k_ch = _clean_utf8(k_str)
            if not isinstance(raw_k, str) or k_ch:
                remediations.append(f"{path}: normalized non-string/surrogate object key")
                changed_any = True
            v_clean, v_ch = _remediate_json_tree(raw_v, f"{path}.{k_clean}", remediations)
            out_dict[k_clean] = v_clean
            changed_any = changed_any or v_ch
        if not changed_any:
            return value, False
        return out_dict, True
    return value, False


def _dedupe_str_tuple(values: tuple[str, ...], field_name: str, remediations: list[str]) -> tuple[tuple[str, ...], bool]:
    cleaned: list[str] = []
    seen: set[str] = set()
    changed = False
    for item in values:
        s = item.strip() if isinstance(item, str) else str(item).strip()
        if s != item:
            changed = True
        if not s:
            changed = True
            continue
        if s in seen:
            changed = True
            continue
        seen.add(s)
        cleaned.append(s)
    if changed:
        remediations.append(f"{field_name}: deduplicated/trimmed allowlist tuple")
        return tuple(cleaned), True
    return values, False


def emit_input_remediation_event(
    run_root: Path | None,
    *,
    job_id: str = "-",
    attempt_id: str = "-",
    scope: str,
    remediations: Sequence[str],
) -> None:
    if run_root is None or not remediations:
        return
    try:
        from appsec_review.observability.events import PipelineLog
        PipelineLog(run_root).write(
            "LLM_INPUT_SHAPE_REMEDIATED",
            run_id=Path(run_root).name,
            job_id=job_id,
            attempt_id=attempt_id,
            details={
                "scope": scope[:128],
                "remediation_count": len(remediations),
                "remediations": [str(item)[:256] for item in list(remediations)[:16]],
            },
        )
    except Exception:
        pass


def verify_and_remediate_request_input(
    request: Any,
    *,
    run_root: Path | None = None,
    job_id: str = "-",
    attempt_id: str = "-",
) -> tuple[Any, tuple[str, ...]]:
    """Verify and deterministically remediate `ModelRequest` or `ReviewModelRequest` input shapes.

    Clean requests return `(request, ())` with exact object identity preserved (`out is request`).
    """
    from .request import ModelRequest, ReviewModelRequest

    remediations: list[str] = []
    updates: dict[str, Any] = {}

    if isinstance(request, (ModelRequest, ReviewModelRequest)):
        raw_reasoning = request.reasoning
        if isinstance(raw_reasoning, str):
            norm_r = raw_reasoning.strip().lower()
            if norm_r != raw_reasoning and norm_r in _VALID_REASONING:
                updates["reasoning"] = norm_r
                remediations.append(f"reasoning: normalized {raw_reasoning!r} -> {norm_r!r}")

    if isinstance(request, ModelRequest):
        fixed_summary, ch_sum = _remediate_json_tree(request.summary, "$.summary", remediations)
        if ch_sum and isinstance(fixed_summary, Mapping):
            updates["summary"] = fixed_summary
        for field_name in (
            "allowed_scanners",
            "allowed_build_systems",
            "allowed_components",
            "allowed_paths",
            "allowed_build_units",
            "allowed_image_profiles",
        ):
            tup = getattr(request, field_name)
            if isinstance(tup, tuple):
                deduped, ch_tup = _dedupe_str_tuple(tup, field_name, remediations)
                if ch_tup:
                    updates[field_name] = deduped
    elif isinstance(request, ReviewModelRequest):
        fixed_task, ch_task = _remediate_json_tree(request.task_input, "$.task_input", remediations)
        if ch_task and isinstance(fixed_task, Mapping):
            updates["task_input"] = fixed_task
        fixed_tx, ch_tx = _remediate_json_tree(request.transcript, "$.transcript", remediations)
        if ch_tx and isinstance(fixed_tx, tuple):
            updates["transcript"] = fixed_tx

    if not updates:
        return request, ()

    remediated = replace(request, **updates)
    emit_input_remediation_event(
        run_root,
        job_id=job_id,
        attempt_id=attempt_id,
        scope=f"request:{getattr(request, 'role', '') or getattr(request, 'schema', '')}",
        remediations=remediations,
    )
    return remediated, tuple(remediations)


def _bound_poc_text(value: Any, fallback: str, field_label: str, remediations: list[str]) -> str:
    s = str(value).strip() if value is not None else ""
    if not s:
        remediations.append(f"{field_label}: populated empty text with fallback")
        s = fallback
    if len(s) > _POC_TEXT_LIMIT:
        remediations.append(f"{field_label}: truncated {len(s)} chars to {_POC_TEXT_LIMIT}")
        s = s[:_POC_TEXT_LIMIT].rstrip() or fallback[:_POC_TEXT_LIMIT]
    return s


def verify_and_remediate_poc_candidates(
    candidates: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, str]]]:
    """Verify and deterministically remediate `poc_candidates` before handoff schema validation.

    Returns `(valid_candidates, remediations, isolated_candidate_gaps)` so an invalid or
    irremediable single candidate (such as an unaccepted `judge_verdict` or malformed entity ID)
    never faults an entire `job_inference_security_review` publication run.
    """
    valid: list[dict[str, Any]] = []
    remediations: list[str] = []
    isolated: list[dict[str, str]] = []
    seen_claims: set[str] = set()

    for idx, raw in enumerate(candidates):
        loc = f"$.poc_candidates[{idx}]"
        if not isinstance(raw, Mapping):
            isolated.append({"claim_id": f"index-{idx}", "reason": f"{loc}: entry is not an object"})
            continue

        claim_id = str(raw.get("claim_id") or "").strip()
        if not _POC_CLAIM_ID.fullmatch(claim_id):
            isolated.append({"claim_id": claim_id or f"index-{idx}", "reason": f"{loc}.claim_id is malformed"})
            continue
        if claim_id in seen_claims:
            remediations.append(f"{loc}: deduplicated repeated claim_id {claim_id}")
            continue

        package_id = str(raw.get("package_id") or "").strip()
        if not _POC_PACKAGE_ID.fullmatch(package_id):
            isolated.append({"claim_id": claim_id, "reason": f"{loc}.package_id is malformed"})
            continue

        raw_state = str(raw.get("state") or "").strip().lower()
        if raw_state != raw.get("state") and raw_state in _POC_STATES:
            remediations.append(f"{loc}.state: normalized {raw.get('state')!r} -> {raw_state!r}")
        if raw_state not in _POC_STATES:
            isolated.append({"claim_id": claim_id, "reason": f"{loc}.state {raw.get('state')!r} not in {sorted(_POC_STATES)}"})
            continue

        raw_jv = raw.get("judge_verdict")
        norm_jv = "not_convened" if raw_jv is None else str(raw_jv).strip().lower()
        if norm_jv != raw_jv and norm_jv in _HANDOFF_POC_VERDICTS:
            remediations.append(f"{loc}.judge_verdict: normalized {raw_jv!r} -> {norm_jv!r}")
        if norm_jv not in _HANDOFF_POC_VERDICTS:
            isolated.append({
                "claim_id": claim_id,
                "reason": f"{loc}.judge_verdict {raw_jv!r} is outside closed handoff set {sorted(_HANDOFF_POC_VERDICTS)}",
            })
            continue

        fp = raw.get("finding_package")
        if (
            not isinstance(fp, Mapping)
            or not isinstance(fp.get("finding_package_id"), str)
            or not _POC_FINDING_ID.fullmatch(fp["finding_package_id"].strip())
            or not isinstance(fp.get("sha256"), str)
            or not _POC_SHA256.fullmatch(fp["sha256"].strip().lower())
        ):
            isolated.append({"claim_id": claim_id, "reason": f"{loc}.finding_package is malformed"})
            continue
        clean_fp = {
            "finding_package_id": fp["finding_package_id"].strip(),
            "sha256": fp["sha256"].strip().lower(),
        }

        raw_refs = raw.get("evidence_refs")
        if not isinstance(raw_refs, Sequence) or isinstance(raw_refs, (str, bytes)):
            raw_refs = ()
        clean_refs: list[str] = []
        seen_ref: set[str] = set()
        for r_item in raw_refs:
            r_id = str(r_item.get("relation_id") if isinstance(r_item, Mapping) else r_item or "").strip()
            if _POC_EVREL.fullmatch(r_id) and r_id not in seen_ref:
                seen_ref.add(r_id)
                clean_refs.append(r_id)
                if len(clean_refs) >= 256:
                    break
        if list(raw_refs) != clean_refs:
            remediations.append(f"{loc}.evidence_refs: normalized/deduplicated {len(raw_refs)} -> {len(clean_refs)} refs")

        basis = raw.get("poc_basis")
        brief = basis.get("brief") if isinstance(basis, Mapping) else None
        if not isinstance(brief, Mapping):
            isolated.append({"claim_id": claim_id, "reason": f"{loc}.poc_basis.brief is missing"})
            continue

        entry_ids = list(dict.fromkeys(
            s for s in (str(x).strip() for x in (brief.get("entry") or ()))
            if _POC_ENTITY.fullmatch(s)
        ))[:_POC_LIST_LIMITS["entry"]]
        path_ids = list(dict.fromkeys(
            s for s in (str(x).strip() for x in (brief.get("path") or ()))
            if _POC_ENTITY.fullmatch(s)
        ))[:_POC_LIST_LIMITS["path"]]

        raw_triggers = brief.get("trigger")
        clean_triggers: list[dict[str, str]] = []
        if isinstance(raw_triggers, Sequence) and not isinstance(raw_triggers, (str, bytes)):
            for t_idx, trow in enumerate(raw_triggers[:_POC_LIST_LIMITS["trigger"]]):
                if not isinstance(trow, Mapping):
                    continue
                clean_triggers.append({
                    k: _bound_poc_text(trow.get(k), k, f"{loc}.trigger[{t_idx}].{k}", remediations)
                    for k in _TRIGGER_KEYS
                })

        if not (entry_ids and path_ids and clean_triggers):
            isolated.append({
                "claim_id": claim_id,
                "reason": f"{loc}.poc_basis lacks non-empty valid entry/path/trigger entities",
            })
            continue

        clean_pre = [
            _bound_poc_text(item, "default configuration", f"{loc}.preconditions", remediations)
            for item in list(brief.get("preconditions") or ())[:_POC_LIST_LIMITS["preconditions"]]
            if item is not None and str(item).strip()
        ]
        clean_unk = [
            _bound_poc_text(item, "runtime state", f"{loc}.unknowns", remediations)
            for item in list(brief.get("unknowns") or ())[:_POC_LIST_LIMITS["unknowns"]]
            if item is not None and str(item).strip()
        ]
        clean_brief = {
            "entry": entry_ids,
            "path": path_ids,
            "trigger": clean_triggers,
            "input_format": _bound_poc_text(brief.get("input_format"), "structured input", f"{loc}.input_format", remediations),
            "preconditions": list(dict.fromkeys(clean_pre)),
            "expected_observation": _bound_poc_text(
                brief.get("expected_observation"), "security invariant violation", f"{loc}.expected_observation", remediations
            ),
            "unknowns": list(dict.fromkeys(clean_unk)),
        }
        computed_sha = hashlib.sha256(canonical_json(clean_brief)).hexdigest()
        if basis.get("sha256") != computed_sha:
            remediations.append(f"{loc}.poc_basis.sha256: recomputed canonical digest")

        seen_claims.add(claim_id)
        valid.append({
            "claim_id": claim_id,
            "package_id": package_id,
            "state": raw_state,
            "judge_verdict": norm_jv,
            "poc_basis": {"sha256": computed_sha, "brief": clean_brief},
            "finding_package": clean_fp,
            "evidence_refs": clean_refs,
        })

    return valid, remediations, isolated


def verify_and_remediate_handoff_collections(
    handoff: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Ensure `uniqueItems` and sort/bound invariants hold on handoff arrays before schema check."""
    out = dict(handoff)
    remediations: list[str] = []

    if isinstance(out.get("gap_ids"), list):
        dedup_gaps = list(dict.fromkeys(str(g) for g in out["gap_ids"] if isinstance(g, str) and g))[:100_000]
        if dedup_gaps != out["gap_ids"]:
            remediations.append(f"gap_ids: deduplicated {len(out['gap_ids'])} -> {len(dedup_gaps)}")
            out["gap_ids"] = dedup_gaps

    for key, id_field in (("finding_packages", "finding_package_id"), ("score_packages", "score_id")):
        if isinstance(out.get(key), list):
            seen_ids: set[str] = set()
            dedup_items: list[dict[str, Any]] = []
            for item in out[key]:
                if isinstance(item, Mapping):
                    ident = str(item.get(id_field) or "")
                    if ident and ident not in seen_ids:
                        seen_ids.add(ident)
                        dedup_items.append(dict(item))
            if len(dedup_items) != len(out[key]):
                remediations.append(f"{key}: deduplicated {len(out[key])} -> {len(dedup_items)}")
                out[key] = dedup_items

    if isinstance(out.get("possible_duplicates"), list):
        seen_pairs: set[tuple[str, str]] = set()
        dedup_pairs: list[list[str]] = []
        for pair in out["possible_duplicates"]:
            if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[0] != pair[1]:
                norm_pair = (str(pair[0]), str(pair[1]))
                if norm_pair not in seen_pairs:
                    seen_pairs.add(norm_pair)
                    dedup_pairs.append([norm_pair[0], norm_pair[1]])
        if dedup_pairs != out["possible_duplicates"]:
            remediations.append("possible_duplicates: deduplicated/normalized claim pairs")
            out["possible_duplicates"] = dedup_pairs[:10_000]

    return out, remediations
