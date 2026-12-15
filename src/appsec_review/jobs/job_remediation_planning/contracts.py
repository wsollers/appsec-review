"""Closed model answer validation and hash-bound planning contract checks."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from appsec_review.config.remediation import RemediationBounds, exact
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.completion_contracts import REMEDIATION_PLAN_SCHEMA, FindingBinding
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review.models import IntegrityError
from appsec_review.storage import canonical_json
from .patches import ExactPatch, PatchError, parse_patch, patched_bytes

STATUSES = ("proposal_generated", "manual_design_required", "insufficient_evidence", "capped")
ANSWER_FIELDS = {"status", "reason", "violated_invariant", "corrected_invariant", "evidence_ids", "patch",
                 "compatibility_effects", "affected_interfaces", "residual_risks", "deployment_prerequisites",
                 "regression_spec", "validation_checks", "scope_limitations"}
REGRESSION_FIELDS = {"fixtures", "assertions", "positive_cases", "negative_cases", "before", "after",
                     "safety_assertion"}
LIST_FIELDS = {"compatibility_effects", "affected_interfaces", "residual_risks", "deployment_prerequisites",
               "validation_checks", "scope_limitations"}


def text(value: Any, bounds: RemediationBounds, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > bounds.max_text_chars:
        raise ValueError(f"{where} requires bounded nonempty text")
    return value


def texts(value: Any, bounds: RemediationBounds, where: str, *, nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or len(value) > bounds.max_list_items or (nonempty and not value):
        raise ValueError(f"{where} requires a bounded {'nonempty ' if nonempty else ''}list")
    return [text(item, bounds, where) for item in value]


@dataclass(frozen=True, slots=True)
class PlanAnswer:
    document: Mapping[str, Any]
    patch: ExactPatch | None

    @classmethod
    def from_mapping(cls, value: Any, bounds: RemediationBounds, *, evidence_ids: set[str]) -> PlanAnswer:
        body = exact(value, ANSWER_FIELDS, "remediation writer answer")
        if body["status"] not in STATUSES[:3]:
            raise ValueError("writer status must be proposal_generated, manual_design_required or insufficient_evidence")
        for key in ("reason", "violated_invariant", "corrected_invariant"):
            text(body[key], bounds, key)
        cites = texts(body["evidence_ids"], bounds, "evidence_ids", nonempty=True)
        if len(set(cites)) != len(cites) or not set(cites) <= evidence_ids:
            raise ValueError("writer cites evidence outside the accepted confirmed finding")
        for key in LIST_FIELDS:
            texts(body[key], bounds, key)
        regression = exact(body["regression_spec"], REGRESSION_FIELDS, "regression_spec")
        for key in ("fixtures", "assertions", "positive_cases", "negative_cases"):
            texts(regression[key], bounds, f"regression_spec.{key}", nonempty=True)
        for key in ("before", "after", "safety_assertion"):
            text(regression[key], bounds, f"regression_spec.{key}")
        patch = parse_patch(body["patch"], bounds) if body["patch"] is not None else None
        if (body["status"] == "proposal_generated") != (patch is not None):
            raise ValueError("only a proposal_generated answer must include an exact patch")
        return cls(body, patch)


_ALLOWED_NEW_FILE_SUFFIXES = frozenset({
    ".h", ".hpp", ".c", ".cc", ".cpp", ".cxx",
    ".py", ".java", ".js", ".ts", ".go", ".rs", ".cs", ".rb", ".php",
})


def build_model_facing_writer_task(task: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, str]]:
    """Compact model-facing task: relabels 64-hex evrel IDs to E1..En and adds line-numbered windows."""
    ev_map: dict[str, str] = {}
    compact_ev: list[dict[str, Any]] = []
    cited_lines_by_path: dict[str, set[int]] = {}
    import re as _re
    for idx, rel in enumerate(task.get("accepted_evidence") or (), start=1):
        alias = f"E{idx}"
        rid = str(rel["relation_id"])
        ev_map[alias] = rid
        loc = str(rel.get("locator") or "")
        path_part = loc.split(":", 1)[0] if ":" in loc else ""
        m = _re.search(r":(\d+)(?:-(\d+))?", loc)
        if path_part and m:
            s_ln = int(m.group(1))
            e_ln = int(m.group(2) or s_ln)
            cited_lines_by_path.setdefault(path_part, set()).update(range(max(1, s_ln - 35), e_ln + 36))
        compact_ev.append({
            "id": alias,
            "predicate": rel.get("predicate"),
            "kind": rel.get("kind"),
            "entity_kind": rel.get("entity_kind"),
            "locator": loc.split("@", 1)[0],
        })

    compact_files: list[dict[str, Any]] = []
    for f in task.get("source_files") or ():
        fpath = str(f["path"])
        ftext = str(f.get("text") or "")
        flines = ftext.splitlines(keepends=True)
        wanted_lines = cited_lines_by_path.get(fpath)
        if not wanted_lines or len(flines) <= 450:
            numbered = "".join(f"{i:4d}| {ln}" for i, ln in enumerate(flines, start=1))
        else:
            chunks: list[str] = []
            prev = 0
            for i in sorted(ln_no for ln_no in wanted_lines if 1 <= ln_no <= len(flines)):
                if prev and i > prev + 1:
                    chunks.append(" ...|\n")
                chunks.append(f"{i:4d}| {flines[i - 1]}")
                prev = i
            numbered = "".join(chunks)
        compact_files.append({
            "path": fpath,
            "total_lines": len(flines),
            "numbered_lines": numbered,
        })

    model_task = {
        "kind": task["kind"],
        "finding": {"claim_id": task["finding"]["claim_id"][:22]},
        "title": task["title"],
        "accepted_evidence": compact_ev,
        "source_files": compact_files,
        "source_gaps": task.get("source_gaps", []),
        "bounds": task["bounds"],
        "answer_fields": task["answer_fields"],
        "answer_shape": {
            **task["answer_shape"],
            "evidence_ids": ["<1..8 E1..En labels from accepted_evidence>"],
            "patch": (
                "For proposal_generated: {\"schema\": \"appsec-review/remediation-exact-patch/1\", \"files\": "
                "[{\"path\": \"<admitted path>\", \"edits\": [{\"old\": \"<exact verbatim contiguous lines from "
                "source_files (without line-number prefix)>\", \"new\": \"<replacement lines>\"}]}]} — DO NOT "
                "manually count UTF-8 byte offsets; the application computes exact start/end bytes and before_sha256 "
                "deterministically from your exact `old` substring! Use null for non-proposal outcomes."
            ),
        },
        "regression_spec_fields": task["regression_spec_fields"],
    }
    return model_task, ev_map


def canonicalize_writer_answer_patch(
    raw_value: Any,
    source_files: Mapping[str, Mapping[str, Any]],
    ev_map: Mapping[str, str] | None = None,
) -> Any:
    """Expand E1..En labels and compute exact UTF-8 [start, end) byte offsets + before_sha256 from unique `old`."""
    if not isinstance(raw_value, Mapping):
        return raw_value
    out = dict(raw_value)
    if ev_map and isinstance(out.get("evidence_ids"), list):
        mapped_ids: list[str] = []
        for item in out["evidence_ids"]:
            s = str(item).strip()
            resolved = ev_map.get(s, s)
            if resolved not in mapped_ids:
                mapped_ids.append(resolved)
        out["evidence_ids"] = mapped_ids

    patch = out.get("patch")
    if not isinstance(patch, Mapping) or not isinstance(patch.get("files"), list):
        return out

    canon_files: list[dict[str, Any]] = []
    for frow in patch["files"]:
        if not isinstance(frow, Mapping):
            canon_files.append(frow)
            continue
        fcopy = dict(frow)
        fpath = str(fcopy.get("path") or "")
        src_entry = source_files.get(fpath)
        is_new = bool(fcopy.get("absence_proof") is True and fpath not in source_files)
        if is_new:
            fcopy["before_sha256"] = None
            fcopy["absence_proof"] = True
            if isinstance(fcopy.get("edits"), list) and len(fcopy["edits"]) == 1 and isinstance(fcopy["edits"][0], Mapping):
                ed0 = dict(fcopy["edits"][0])
                ed0.setdefault("start", 0)
                ed0.setdefault("end", 0)
                ed0.setdefault("old", "")
                fcopy["edits"] = [ed0]
            canon_files.append(fcopy)
            continue

        if src_entry is not None:
            fcopy["before_sha256"] = src_entry["sha256"]
            fcopy["absence_proof"] = False
            data = str(src_entry["text"]).encode("utf-8")
            raw_edits = fcopy.get("edits")
            if isinstance(raw_edits, list):
                resolved_edits: list[dict[str, Any]] = []
                cursor_hint = 0
                for ed in raw_edits:
                    if not isinstance(ed, Mapping) or not isinstance(ed.get("old"), str) or not isinstance(ed.get("new"), str):
                        resolved_edits.append(ed)
                        continue
                    ecopy = {"old": ed["old"], "new": ed["new"]}
                    old_b = ed["old"].encode("utf-8")
                    st_raw, en_raw = ed.get("start"), ed.get("end")
                    if (type(st_raw) is int and type(en_raw) is int and 0 <= st_raw <= en_raw <= len(data)
                            and data[st_raw:en_raw] == old_b and old_b):
                        ecopy["start"], ecopy["end"] = st_raw, en_raw
                        cursor_hint = en_raw
                    elif old_b:
                        positions: list[int] = []
                        pos = data.find(old_b)
                        while pos != -1:
                            positions.append(pos)
                            pos = data.find(old_b, pos + 1)
                        if len(positions) == 1:
                            ecopy["start"] = positions[0]
                            ecopy["end"] = positions[0] + len(old_b)
                            cursor_hint = ecopy["end"]
                        elif len(positions) > 1:
                            anchor = st_raw if type(st_raw) is int and st_raw >= 0 else cursor_hint
                            after = [p for p in positions if p >= cursor_hint]
                            chosen = min(after or positions, key=lambda p: abs(p - anchor))
                            ecopy["start"] = chosen
                            ecopy["end"] = chosen + len(old_b)
                            cursor_hint = ecopy["end"]
                        else:
                            # Strip accidental trailing whitespace differences per line if exact match missed
                            norm_lines = [ln.rstrip(" \t") for ln in ed["old"].splitlines()]
                            src_lines = str(src_entry["text"]).splitlines(keepends=True)
                            matched_span: tuple[int, int, str] | None = None
                            win = len(norm_lines)
                            if win > 0:
                                for i in range(len(src_lines) - win + 1):
                                    cand_slice = src_lines[i:i + win]
                                    if [ln.rstrip("\r\n").rstrip(" \t") for ln in cand_slice] == norm_lines:
                                        exact_old = "".join(cand_slice)
                                        if not ed["old"].endswith("\n") and exact_old.endswith("\n"):
                                            exact_old = exact_old[:-1]
                                        b_start = len("".join(src_lines[:i]).encode("utf-8"))
                                        b_end = b_start + len(exact_old.encode("utf-8"))
                                        matched_span = (b_start, b_end, exact_old)
                                        break
                            if matched_span is not None:
                                ecopy["start"], ecopy["end"], ecopy["old"] = matched_span
                                cursor_hint = matched_span[1]
                            else:
                                ecopy["start"] = st_raw if type(st_raw) is int else -1
                                ecopy["end"] = en_raw if type(en_raw) is int else -1
                    else:
                        ecopy["start"] = st_raw if type(st_raw) is int else 0
                        ecopy["end"] = en_raw if type(en_raw) is int else 0
                    resolved_edits.append(ecopy)
                if all(isinstance(x, Mapping) and type(x.get("start")) is int for x in resolved_edits):
                    resolved_edits.sort(key=lambda x: int(x["start"]))
                fcopy["edits"] = resolved_edits
        canon_files.append(fcopy)
    out["patch"] = {"schema": patch.get("schema", "appsec-review/remediation-exact-patch/1"), "files": canon_files}
    return out


def verify_patch_scope(patch: ExactPatch, source_files: Mapping[str, Mapping[str, Any]], builds: Any,
                       bounds: RemediationBounds) -> None:
    for row in patch.document["files"]:
        name = row["path"]
        if row["before_sha256"] is not None:
            if name not in source_files or source_files[name]["sha256"] != row["before_sha256"]:
                raise PatchError("patch edit was not read from admitted source evidence")
            source = source_files[name]
        else:
            parents = {PurePosixPath(key).parent: value for key, value in source_files.items()}
            if PurePosixPath(name).parent not in parents or PurePosixPath(name).suffix not in _ALLOWED_NEW_FILE_SUFFIXES:
                raise PatchError("new file is outside the evidence-related source directory")
            source = parents[PurePosixPath(name).parent]
        located = builds.locate(source["path"])
        ws_unit: Any = located.unit
        if ws_unit is None and hasattr(builds, "locate_workspace_file"):
            ws_unit = builds.locate_workspace_file(source["path"])
        if ws_unit is None or ws_unit.identity() != source["build"]:
            raise IntegrityError("proposal source build identity changed")
        patched_bytes(ExactPatch({"schema": patch.document["schema"], "files": [row]}),
                      ws_unit.workspace, ws_unit.workspace_manifest, bounds)


def verify_plan(run_root: Path, reference: Mapping[str, Any], *, review_handoff: Mapping[str, Any],
                finding: Mapping[str, Any], schemas: SchemaSet) -> dict[str, Any]:
    plan = read_bound_json(run_root, reference)
    errors = schemas.errors("plan", plan)
    if errors:
        raise IntegrityError(f"remediation plan schema mismatch: {'; '.join(errors[:3])}")
    if (plan["schema"] != REMEDIATION_PLAN_SCHEMA or plan["run_id"] != run_root.name
            or plan["upstream"]["review_handoff"] != review_handoff
            or FindingBinding.from_mapping(plan["finding"]).as_dict() != dict(finding)):
        raise IntegrityError("remediation plan is bound to another run, review or finding")
    context = read_bound_json(run_root, plan["provenance"]["source_context"])
    receipt = read_bound_json(run_root, plan["provenance"]["writer_receipt"])
    patch = read_bound_json(run_root, plan["patch"]) if plan["patch"] is not None else None
    answer = {key: plan[key] for key in ANSWER_FIELDS if key != "patch"}
    answer["patch"] = patch
    if (context.get("finding") != dict(finding) or context.get("adjudication_id") != plan["adjudication_id"]
            or receipt.get("role") != "remediation_writer" or receipt.get("status") != "answered"
            or receipt.get("cell_id") != f"remediation-writer:{finding['claim_id']}"
            or receipt.get("guidance_bundle_sha256") != plan["provenance"]["guidance_bundle_sha256"]
            or receipt.get("result_sha256") != hashlib.sha256(canonical_json(answer)).hexdigest()
            or (plan["status"] == "proposal_generated") != (patch is not None)):
        raise IntegrityError("remediation plan disagrees with its source context or writer receipt")
    return plan
