"""GitHub PR review comment, Security Issue, and Code Scanning SARIF exporter.

Projects an accepted review run's ``final-report.json``, ``findings.sarif``, gate-bound
dossiers, PoC ``slim_reproducer.json`` / ``sandbox-execution.json``, and remediation
exact-edit proposals + ``sandbox-repro-validation.json`` into ready-to-post GitHub API/CLI
deliverables using lock-free atomic file replacement.
"""
from __future__ import annotations

import base64
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
import difflib
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
from typing import Any

from appsec_review.jobs.artifacts import (
    DOSSIER_PUBLICATIONS,
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    POC_GENERATION_SUMMARY,
    POC_REPRODUCERS,
    REMEDIATION_PLANNING_SUMMARY,
    REMEDIATION_PROPOSALS,
    REMEDIATION_VALIDATION_RECEIPTS,
    REMEDIATION_VALIDATION_SUMMARY,
)
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.reporting.dimensions import DIMENSIONS, dimension_of_package, owasp_of_cwe_or_domain
from appsec_review.reporting.sarif_contracts import SARIF_DOCUMENT_NAME
from appsec_review.reporting.sarif_export import export_sarif_bundle
from appsec_review.review.secret_redaction import (
    holds_hidden_part,
    redact_diff_for_people,
    redact_source_for_people,
)
from appsec_review.runtime.artifacts import (
    current_link_path,
    resolve_artifact_inputs,
    resolve_current_attempt,
)
from appsec_review.storage import atomic_bytes, file_sha256

SCHEMA = "appsec-review/github-export-bundle/1"
EXACT_PATCH_SCHEMA = "appsec-review/remediation-exact-patch/1"
SLIM_REPRODUCER_SCHEMA = "appsec-review/poc-slim-reproducer/1"
SANDBOX_REPRO_VALIDATION_SCHEMA = "appsec-review/remediation-sandbox-repro-validation/1"
DOSSIER_SCHEMAS = frozenset({"appsec-review/dossier/1", "appsec-review/finding-dossier/1"})

PR_REVIEW_COMMENTS_FILENAME = "pr-review-comments.json"
ISSUES_JSON_FILENAME = "issues.json"
ISSUES_MARKDOWN_FILENAME = "issues.md"
SARIF_UPLOAD_FILENAME = "sarif-upload.json"
SARIF_FILENAME = SARIF_DOCUMENT_NAME
MANIFEST_FILENAME = "manifest.json"

REPO_PLACEHOLDER = "<OWNER>/<REPO>"
PR_NUMBER_PLACEHOLDER = "<PR_NUMBER>"
COMMIT_SHA_PLACEHOLDER = "<COMMIT_SHA>"
REF_PLACEHOLDER = "refs/heads/<BRANCH>"

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_GIT_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_CWE_RE = re.compile(r"\bCWE-([1-9]\d*)\b", re.IGNORECASE)
_ATTEMPT_TARGET_RE = re.compile(r"^attempt_[0-9]{4,}$")
_SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
    "informational": 4,
    "unrated": 5,
}
_ACTIVE_CHAIN_STATUSES = frozenset({
    "confirmed",
    "qualified_supported",
    "confirmed_chain",
    "qualified_chain",
})
_DIM_BY_KEY = {dim.key: dim for dim in DIMENSIONS}


def _as_map(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _clean_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _markdown_fence(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _normalize_repo_path(raw_path: Any) -> str:
    text = _clean_str(raw_path).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if (
        not text
        or text == "unknown"
        or ":" in text
        or any(part in {"", ".", ".."} for part in text.split("/"))
    ):
        raise ValueError(f"invalid repository-relative path: {raw_path!r}")
    return text


def _try_normalize_repo_path(raw_path: Any) -> str | None:
    try:
        return _normalize_repo_path(raw_path)
    except ValueError:
        return None


def _pos_int(value: Any) -> int | None:
    if type(value) is int and value >= 1:
        return value
    if isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
        if parsed >= 1:
            return parsed
    return None


def _normalize_severity(value: Any) -> str:
    lowered = _clean_str(value).lower()
    if lowered == "informational":
        return "info"
    if lowered in _SEVERITY_ORDER:
        return lowered
    return "unrated"


def _extract_cwes(*sources: Any) -> list[str]:
    nums: set[int] = set()
    for src in sources:
        if src is None or isinstance(src, bool):
            continue
        if isinstance(src, str):
            for match in _CWE_RE.finditer(src):
                nums.add(int(match.group(1)))
        elif isinstance(src, Mapping):
            for key in ("cwe", "weakness_cwe", "cwe_id", "cwes", "cwe_ids"):
                if key in src:
                    for item in _extract_cwes(src[key]):
                        nums.add(int(item.split("-", 1)[1]))
        elif isinstance(src, Sequence) and not isinstance(src, (str, bytes)):
            for entry in src:
                for item in _extract_cwes(entry):
                    nums.add(int(item.split("-", 1)[1]))
    return [f"CWE-{num}" for num in sorted(nums)]


def _atomic_pretty_json(path: Path, payload: Any) -> tuple[bytes, str]:
    encoded = (json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    atomic_bytes(path, encoded)
    return encoded, digest


def _atomic_raw_bytes(path: Path, payload: bytes) -> str:
    digest = hashlib.sha256(payload).hexdigest()
    atomic_bytes(path, payload)
    return digest


def _is_canonical_current_symlink(candidate: Path, parts: tuple[str, ...], index: int) -> bool:
    if index != 3 or len(parts) < 4 or parts[0] != "jobs" or parts[3] != "current":
        return False
    try:
        target = os.readlink(candidate)
    except OSError:
        return False
    return bool(_ATTEMPT_TARGET_RE.fullmatch(target))


def _read_run_json_ref(run_root: Path, ref: Any) -> Any | None:
    if not isinstance(ref, Mapping):
        return None
    rel = ref.get("path")
    sha = ref.get("sha256")
    if isinstance(rel, str) and isinstance(sha, str) and len(sha) == 64:
        try:
            return read_bound_json(run_root, ref)
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(rel, str) or not rel:
        return None
    pure = PurePosixPath(rel)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return None
    # Never read unsealed attempt_* directories directly; allow only canonical current symlinks.
    if len(pure.parts) >= 4 and pure.parts[0] == "jobs" and _ATTEMPT_TARGET_RE.fullmatch(pure.parts[3]):
        return None
    cur = run_root
    for idx, part in enumerate(pure.parts):
        cur = cur / part
        if cur.is_symlink() and not _is_canonical_current_symlink(cur, pure.parts, idx):
            return None
    resolved = cur.resolve()
    if run_root.resolve() not in resolved.parents or not resolved.is_file():
        return None
    if isinstance(sha, str) and sha and file_sha256(resolved) != sha:
        return None
    try:
        return json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _iter_current_artifact_files(run_root: Path, artifact: Any) -> list[tuple[str, Path]]:
    opt_artifact = replace(artifact, optional=True)
    resolved = resolve_artifact_inputs(run_root, opt_artifact)
    if resolved:
        return [(item.relative_path, item.path) for item in resolved if item.path.is_file()]
    if resolve_current_attempt(run_root, opt_artifact.job, "default") is None:
        return []
    out_dir = current_link_path(run_root, opt_artifact.job, "default") / "out" / opt_artifact.name
    if not out_dir.is_dir():
        return []
    matches: list[tuple[str, Path]] = []
    for candidate in out_dir.glob(opt_artifact.pattern):
        if candidate.is_file():
            rel = candidate.relative_to(out_dir).as_posix()
            matches.append((rel, candidate))
    matches.sort(key=lambda pair: pair[0])
    return matches


def _load_final_report(run_root: Path) -> dict[str, Any]:
    for rel, path in _iter_current_artifact_files(run_root, FINAL_REPORT_PUBLICATIONS):
        if rel == "final-report.json" or rel.endswith("/final-report.json"):
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(loaded, Mapping):
                raise ValueError("final-report.json must decode to a JSON object")
            return dict(loaded)
    raise FileNotFoundError(f"final-report.json not found in {run_root}")


def _load_existing_sarif(run_root: Path) -> tuple[bytes, dict[str, Any]] | None:
    candidates = _iter_current_artifact_files(run_root, FINAL_REPORT_SARIF)
    chosen: Path | None = None
    for rel, path in candidates:
        if rel == SARIF_FILENAME or rel.endswith(f"/{SARIF_FILENAME}"):
            chosen = path
            break
    if chosen is None and candidates:
        chosen = candidates[0][1]
    if chosen is None:
        return None
    raw = chosen.read_bytes()
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, Mapping):
        raise ValueError("findings.sarif must decode to a JSON object")
    return raw, dict(parsed)


def _index_sarif_results(sarif_log: Mapping[str, Any] | None) -> tuple[dict[str, Mapping[str, Any]], int]:
    if not isinstance(sarif_log, Mapping):
        return {}, 0
    runs = sarif_log.get("runs")
    if not isinstance(runs, Sequence) or not runs or not isinstance(runs[0], Mapping):
        return {}, 0
    results = runs[0].get("results")
    if not isinstance(results, Sequence):
        return {}, 0
    indexed: dict[str, Mapping[str, Any]] = {}
    count = 0
    for res in results:
        if not isinstance(res, Mapping):
            continue
        count += 1
        props = _as_map(res.get("properties"))
        fps = _as_map(res.get("partialFingerprints"))
        for key in (fps.get("primaryFindingId/v1"), props.get("finding_id"), props.get("claim_id")):
            if isinstance(key, str) and key and key not in indexed:
                indexed[key] = res
    return indexed, count


def _load_dossiers(run_root: Path, report: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    by_key: dict[str, Mapping[str, Any]] = {}
    dossiers_sec = report.get("dossiers")
    if isinstance(dossiers_sec, Mapping):
        for item in dossiers_sec.get("items") or ():
            if not isinstance(item, Mapping) or item.get("kind") != "confirmed_finding":
                continue
            files = _as_map(item.get("files"))
            doc = _read_run_json_ref(run_root, files.get("json"))
            if isinstance(doc, Mapping) and doc.get("schema") in DOSSIER_SCHEMAS:
                finding = item.get("finding") if isinstance(item.get("finding"), Mapping) else doc.get("finding")
                if isinstance(finding, Mapping):
                    for k in (finding.get("finding_package_id"), finding.get("claim_id")):
                        if isinstance(k, str) and k:
                            by_key[k] = doc
    for _rel, path in _iter_current_artifact_files(run_root, DOSSIER_PUBLICATIONS):
        if not path.name.endswith(".json"):
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping) or doc.get("schema") not in DOSSIER_SCHEMAS:
            continue
        if doc.get("kind") != "confirmed_finding":
            continue
        finding = doc.get("finding")
        if isinstance(finding, Mapping):
            for k in (finding.get("finding_package_id"), finding.get("claim_id")):
                if isinstance(k, str) and k and k not in by_key:
                    by_key[k] = doc
    return by_key


@dataclass
class _PocInfo:
    status: str = ""
    slim_command: str = ""
    slim_file_name: str = ""
    crash_reproduced: bool | None = None
    negative_control_passed: bool | None = None


def _load_poc_info(run_root: Path, report: Mapping[str, Any]) -> dict[str, _PocInfo]:
    by_key: dict[str, _PocInfo] = {}

    def _entry(key: str) -> _PocInfo:
        info = by_key.get(key)
        if info is None:
            info = _PocInfo()
            by_key[key] = info
        return info

    def _alias(k1: Any, k2: Any) -> None:
        if isinstance(k1, str) and k1 and isinstance(k2, str) and k2:
            if k1 in by_key and k2 not in by_key:
                by_key[k2] = by_key[k1]
            elif k2 in by_key and k1 not in by_key:
                by_key[k1] = by_key[k2]
            elif k1 not in by_key and k2 not in by_key:
                shared = _PocInfo()
                by_key[k1] = shared
                by_key[k2] = shared

    def _ingest_slim(key: str, doc: Mapping[str, Any]) -> None:
        info = _entry(key)
        cmd = _clean_str(doc.get("one_line_command"))
        if cmd and "\n" not in cmd and "\r" not in cmd:
            info.slim_command = cmd
        fname = _clean_str(doc.get("file_name"))
        if fname:
            info.slim_file_name = fname

    def _ingest_sandbox(key: str, doc: Mapping[str, Any]) -> None:
        info = _entry(key)
        if isinstance(doc.get("crash_reproduced"), bool):
            info.crash_reproduced = doc["crash_reproduced"]
        if isinstance(doc.get("negative_control_passed"), bool):
            info.negative_control_passed = doc["negative_control_passed"]
        sb_status = _clean_str(doc.get("status"))
        if sb_status and not info.status:
            info.status = sb_status

    poc_sec = report.get("poc_outcomes")
    if isinstance(poc_sec, Mapping):
        for row in poc_sec.get("items") or ():
            if not isinstance(row, Mapping):
                continue
            cid = _clean_str(row.get("claim_id"))
            fpkg_id = _clean_str(
                row.get("finding_package_id")
                or ((row.get("finding_package") or {}).get("finding_package_id") if isinstance(row.get("finding_package"), Mapping) else "")
                or ((row.get("finding") or {}).get("finding_package_id") if isinstance(row.get("finding"), Mapping) else "")
            )
            _alias(cid, fpkg_id)
            target_key = cid or fpkg_id
            if target_key:
                st = _clean_str(row.get("status"))
                if st:
                    _entry(target_key).status = st

    for _rel, path in _iter_current_artifact_files(run_root, POC_GENERATION_SUMMARY):
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(summary, Mapping):
            continue
        for cand in summary.get("candidates") or ():
            if not isinstance(cand, Mapping):
                continue
            cid = _clean_str(cand.get("claim_id"))
            fpkg = _as_map(cand.get("finding_package"))
            fpkg_id = _clean_str(fpkg.get("finding_package_id"))
            _alias(cid, fpkg_id)
            target_key = cid or fpkg_id
            if not target_key:
                continue
            st = _clean_str(cand.get("status"))
            if st:
                _entry(target_key).status = st
            files = _as_map(cand.get("files"))
            compile_doc = _read_run_json_ref(run_root, files.get("compile"))
            if isinstance(compile_doc, Mapping):
                if isinstance(compile_doc.get("slim_reproducer"), Mapping):
                    _ingest_slim(target_key, compile_doc["slim_reproducer"])
                if isinstance(compile_doc.get("sandbox_execution"), Mapping):
                    _ingest_sandbox(target_key, compile_doc["sandbox_execution"])

    for rel, path in _iter_current_artifact_files(run_root, POC_REPRODUCERS):
        if not path.name.endswith(".json"):
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping):
            continue
        parts = PurePosixPath(rel).parts
        dir_claim = parts[0] if len(parts) >= 2 else ""
        cid = _clean_str(doc.get("claim_id")) or dir_claim
        if not cid:
            continue
        if path.name == "slim_reproducer.json" or doc.get("schema") == SLIM_REPRODUCER_SCHEMA:
            _ingest_slim(cid, doc)
        elif path.name == "sandbox-execution.json":
            _ingest_sandbox(cid, doc)
        elif path.name == "compile.json":
            st = _clean_str(doc.get("status"))
            if st and not _entry(cid).status:
                _entry(cid).status = st
            if isinstance(doc.get("slim_reproducer"), Mapping):
                _ingest_slim(cid, doc["slim_reproducer"])
            if isinstance(doc.get("sandbox_execution"), Mapping):
                _ingest_sandbox(cid, doc["sandbox_execution"])

    return by_key


@dataclass
class _RemediationInfo:
    planning_status: str = ""
    validation_status: str = ""
    violated_invariant: str = ""
    corrected_invariant: str = ""
    reason: str = ""
    validation_checks: tuple[str, ...] = ()
    exact_patch: Mapping[str, Any] | None = None
    source_files: dict[str, dict[str, Any]] | None = None
    patch_stops_repro: bool | None = None
    repro_validation_status: str = ""


def _load_remediation_info(
    run_root: Path,
    report: Mapping[str, Any],
    sarif_by_id: Mapping[str, Mapping[str, Any]],
) -> dict[str, _RemediationInfo]:
    by_key: dict[str, _RemediationInfo] = {}

    def _bind(finding_obj: Any) -> _RemediationInfo | None:
        if not isinstance(finding_obj, Mapping):
            return None
        fpkg_id = _clean_str(finding_obj.get("finding_package_id"))
        cid = _clean_str(finding_obj.get("claim_id"))
        info = (by_key.get(fpkg_id) if fpkg_id else None) or (by_key.get(cid) if cid else None)
        if info is None:
            if not fpkg_id and not cid:
                return None
            info = _RemediationInfo()
        if fpkg_id:
            by_key[fpkg_id] = info
        if cid:
            by_key[cid] = info
        return info

    def _ingest_source_context(info: _RemediationInfo, ctx_doc: Any) -> None:
        if not isinstance(ctx_doc, Mapping):
            return
        files = ctx_doc.get("files")
        if not isinstance(files, Sequence) or isinstance(files, (str, bytes)):
            return
        mapped = dict(info.source_files or {})
        for row in files:
            if isinstance(row, Mapping):
                norm = _try_normalize_repo_path(row.get("path"))
                if norm and isinstance(row.get("text"), str):
                    mapped[norm] = {
                        "path": norm,
                        "text": row["text"],
                        "sha256": _clean_str(row.get("sha256")) or None,
                    }
        if mapped:
            info.source_files = mapped

    def _ingest_plan_doc(plan_doc: Mapping[str, Any], *, local_dir: Path | None = None) -> None:
        info = _bind(plan_doc.get("finding"))
        if info is None:
            return
        st = _clean_str(plan_doc.get("status"))
        if st:
            info.planning_status = st
        if _clean_str(plan_doc.get("violated_invariant")):
            info.violated_invariant = _clean_str(plan_doc.get("violated_invariant"))
        if _clean_str(plan_doc.get("corrected_invariant")):
            info.corrected_invariant = _clean_str(plan_doc.get("corrected_invariant"))
        if _clean_str(plan_doc.get("reason")) and not info.reason:
            info.reason = _clean_str(plan_doc.get("reason"))
        raw_vc = plan_doc.get("validation_checks")
        if isinstance(raw_vc, Sequence) and not isinstance(raw_vc, (str, bytes)):
            info.validation_checks = tuple(_clean_str(x) for x in raw_vc if _clean_str(x))
        patch_field = plan_doc.get("patch")
        if isinstance(patch_field, Mapping):
            if patch_field.get("schema") == EXACT_PATCH_SCHEMA:
                info.exact_patch = patch_field
            else:
                patch_doc = _read_run_json_ref(run_root, patch_field)
                if isinstance(patch_doc, Mapping) and patch_doc.get("schema") == EXACT_PATCH_SCHEMA:
                    info.exact_patch = patch_doc
        if info.exact_patch is None and local_dir is not None and (local_dir / "patch.json").is_file():
            try:
                local_patch = json.loads((local_dir / "patch.json").read_text(encoding="utf-8"))
                if isinstance(local_patch, Mapping) and local_patch.get("schema") == EXACT_PATCH_SCHEMA:
                    info.exact_patch = local_patch
            except (OSError, ValueError):
                pass
        prov = plan_doc.get("provenance")
        if isinstance(prov, Mapping):
            _ingest_source_context(info, _read_run_json_ref(run_root, prov.get("source_context")))
        if info.source_files is None and local_dir is not None and (local_dir / "source-context.json").is_file():
            try:
                _ingest_source_context(
                    info, json.loads((local_dir / "source-context.json").read_text(encoding="utf-8"))
                )
            except (OSError, ValueError):
                pass

    def _ingest_repro_validation(repro_doc: Any) -> None:
        if not isinstance(repro_doc, Mapping):
            return
        info = _bind(repro_doc.get("finding"))
        if info is None:
            return
        if isinstance(repro_doc.get("patch_stops_repro"), bool):
            info.patch_stops_repro = repro_doc["patch_stops_repro"]
        st = _clean_str(repro_doc.get("status"))
        if st:
            info.repro_validation_status = st

    def _ingest_validation_doc(val_doc: Mapping[str, Any], *, local_dir: Path | None = None) -> None:
        info = _bind(val_doc.get("finding"))
        if info is None:
            return
        st = _clean_str(val_doc.get("status"))
        if st:
            info.validation_status = st
        if _clean_str(val_doc.get("reason")):
            info.reason = _clean_str(val_doc.get("reason"))
        plan_doc = _read_run_json_ref(run_root, val_doc.get("plan"))
        if isinstance(plan_doc, Mapping):
            _ingest_plan_doc(plan_doc)
        patch_field = val_doc.get("patch")
        if isinstance(patch_field, Mapping):
            if patch_field.get("schema") == EXACT_PATCH_SCHEMA:
                info.exact_patch = patch_field
            else:
                patch_doc = _read_run_json_ref(run_root, patch_field)
                if isinstance(patch_doc, Mapping) and patch_doc.get("schema") == EXACT_PATCH_SCHEMA:
                    info.exact_patch = patch_doc
        checks = val_doc.get("checks")
        if isinstance(checks, Mapping):
            for chk_key in ("regression_compile", "runtime_regression"):
                chk = checks.get(chk_key)
                if isinstance(chk, Mapping) and isinstance(chk.get("artifact"), Mapping):
                    _ingest_repro_validation(_read_run_json_ref(run_root, chk["artifact"]))
        if local_dir is not None and (local_dir / "sandbox-repro-validation.json").is_file():
            try:
                _ingest_repro_validation(
                    json.loads((local_dir / "sandbox-repro-validation.json").read_text(encoding="utf-8"))
                )
            except (OSError, ValueError):
                pass

    plan_sec = report.get("remediation_planning")
    if isinstance(plan_sec, Mapping):
        for row in plan_sec.get("items") or ():
            if not isinstance(row, Mapping):
                continue
            info = _bind(row.get("finding") or row)
            if info is not None and _clean_str(row.get("status")) and not info.planning_status:
                info.planning_status = _clean_str(row.get("status"))
            plan_doc = _read_run_json_ref(run_root, row.get("plan"))
            if isinstance(plan_doc, Mapping):
                _ingest_plan_doc(plan_doc)

    for _rel, path in _iter_current_artifact_files(run_root, REMEDIATION_PLANNING_SUMMARY):
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(summary, Mapping):
            for row in summary.get("items") or ():
                if isinstance(row, Mapping):
                    info = _bind(row.get("finding") or row)
                    if info is not None and _clean_str(row.get("status")) and not info.planning_status:
                        info.planning_status = _clean_str(row.get("status"))
                    plan_doc = _read_run_json_ref(run_root, row.get("plan"))
                    if isinstance(plan_doc, Mapping):
                        _ingest_plan_doc(plan_doc)

    proposal_files = _iter_current_artifact_files(run_root, REMEDIATION_PROPOSALS)
    for _rel, path in proposal_files:
        if path.name == "plan.json":
            try:
                plan_doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(plan_doc, Mapping):
                _ingest_plan_doc(plan_doc, local_dir=path.parent)
    for _rel, path in proposal_files:
        if path.name == "source-context.json":
            try:
                ctx_doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(ctx_doc, Mapping):
                info = _bind(ctx_doc.get("finding"))
                if info is not None:
                    _ingest_source_context(info, ctx_doc)
                    patch_sibling = path.parent / "patch.json"
                    if info.exact_patch is None and patch_sibling.is_file():
                        try:
                            pdoc = json.loads(patch_sibling.read_text(encoding="utf-8"))
                            if isinstance(pdoc, Mapping) and pdoc.get("schema") == EXACT_PATCH_SCHEMA:
                                info.exact_patch = pdoc
                        except (OSError, ValueError):
                            pass

    val_sec = report.get("remediation_validation")
    if isinstance(val_sec, Mapping):
        for row in val_sec.get("items") or ():
            if not isinstance(row, Mapping):
                continue
            info = _bind(row.get("finding") or row)
            if info is not None and _clean_str(row.get("status")) and not info.validation_status:
                info.validation_status = _clean_str(row.get("status"))
            val_doc = _read_run_json_ref(run_root, row.get("validation"))
            if isinstance(val_doc, Mapping):
                _ingest_validation_doc(val_doc)

    for _rel, path in _iter_current_artifact_files(run_root, REMEDIATION_VALIDATION_SUMMARY):
        try:
            summary = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(summary, Mapping):
            for row in summary.get("items") or ():
                if isinstance(row, Mapping):
                    info = _bind(row.get("finding") or row)
                    if info is not None and _clean_str(row.get("status")) and not info.validation_status:
                        info.validation_status = _clean_str(row.get("status"))
                    val_doc = _read_run_json_ref(run_root, row.get("validation"))
                    if isinstance(val_doc, Mapping):
                        _ingest_validation_doc(val_doc)

    for _rel, path in _iter_current_artifact_files(run_root, REMEDIATION_VALIDATION_RECEIPTS):
        if path.name == "validation.json":
            try:
                val_doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(val_doc, Mapping):
                _ingest_validation_doc(val_doc, local_dir=path.parent)
        elif path.name == "sandbox-repro-validation.json":
            try:
                repro_doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            _ingest_repro_validation(repro_doc)

    for key, sarif_res in sarif_by_id.items():
        fixes = sarif_res.get("fixes")
        if not isinstance(fixes, Sequence) or not fixes or not isinstance(fixes[0], Mapping):
            continue
        fprops = fixes[0].get("properties")
        if not isinstance(fprops, Mapping):
            continue
        info = by_key.get(key)
        if info is None:
            info = _RemediationInfo()
            by_key[key] = info
        if _clean_str(fprops.get("validation_status")) and not info.validation_status:
            info.validation_status = _clean_str(fprops.get("validation_status"))
        if info.exact_patch is None and isinstance(fprops.get("patch"), Mapping):
            pdoc = _read_run_json_ref(run_root, fprops["patch"])
            if isinstance(pdoc, Mapping) and pdoc.get("schema") == EXACT_PATCH_SCHEMA:
                info.exact_patch = pdoc

    return by_key


def _resolve_primary_location(
    pkg: Mapping[str, Any],
    dossier: Mapping[str, Any] | None,
    sarif_res: Mapping[str, Any] | None,
    rem_info: _RemediationInfo | None,
) -> tuple[str | None, int | None, int | None]:
    if isinstance(dossier, Mapping):
        for src in dossier.get("sources") or ():
            if not isinstance(src, Mapping):
                continue
            norm = _try_normalize_repo_path(src.get("path"))
            s_ln = _pos_int(src.get("start_line"))
            if norm and s_ln is not None:
                e_ln = max(s_ln, _pos_int(src.get("end_line")) or s_ln)
                return norm, s_ln, e_ln
        for step in reversed(list(dossier.get("taint_path_timeline") or ())):
            if isinstance(step, Mapping):
                norm = _try_normalize_repo_path(step.get("path"))
                s_ln = _pos_int(step.get("start_line") or step.get("line"))
                if norm and s_ln is not None:
                    e_ln = max(s_ln, _pos_int(step.get("end_line")) or s_ln)
                    return norm, s_ln, e_ln

    if isinstance(sarif_res, Mapping):
        locs = sarif_res.get("locations")
        if isinstance(locs, Sequence) and locs and isinstance(locs[0], Mapping):
            phys = locs[0].get("physicalLocation")
            if isinstance(phys, Mapping):
                uri = _try_normalize_repo_path(_as_map(phys.get("artifactLocation")).get("uri"))
                reg = _as_map(phys.get("region"))
                s_ln = _pos_int(reg.get("startLine"))
                if uri and s_ln is not None:
                    e_ln = max(s_ln, _pos_int(reg.get("endLine")) or s_ln)
                    return uri, s_ln, e_ln

    loc_obj = pkg.get("location") or pkg.get("primary_location")
    if isinstance(loc_obj, Mapping):
        norm = _try_normalize_repo_path(loc_obj.get("path") or loc_obj.get("file") or loc_obj.get("uri"))
        s_ln = _pos_int(loc_obj.get("start_line") or loc_obj.get("line"))
        if norm and s_ln is not None:
            e_ln = max(s_ln, _pos_int(loc_obj.get("end_line")) or s_ln)
            return norm, s_ln, e_ln

    for path_key in ("source_path", "target_path", "file", "primary_path", "uri"):
        norm = _try_normalize_repo_path(pkg.get(path_key))
        s_ln = _pos_int(pkg.get("start_line") or pkg.get("line"))
        if norm and s_ln is not None:
            e_ln = max(s_ln, _pos_int(pkg.get("end_line")) or s_ln)
            return norm, s_ln, e_ln

    raw_pkg_path = _clean_str(pkg.get("path"))
    pkg_s_ln = _pos_int(pkg.get("start_line") or pkg.get("line"))
    if raw_pkg_path and pkg_s_ln is not None and not raw_pkg_path.startswith(("jobs/", "data/")):
        norm = _try_normalize_repo_path(raw_pkg_path)
        if norm:
            e_ln = max(pkg_s_ln, _pos_int(pkg.get("end_line")) or pkg_s_ln)
            return norm, pkg_s_ln, e_ln

    if (
        rem_info is not None
        and isinstance(rem_info.exact_patch, Mapping)
        and rem_info.source_files
        and isinstance(rem_info.exact_patch.get("files"), Sequence)
        and len(rem_info.exact_patch["files"]) == 1
    ):
        frow = rem_info.exact_patch["files"][0]
        norm = _try_normalize_repo_path(frow.get("path") if isinstance(frow, Mapping) else None)
        edits = frow.get("edits") if isinstance(frow, Mapping) else None
        if norm and norm in rem_info.source_files and isinstance(edits, Sequence) and edits:
            ed0 = edits[0]
            if isinstance(ed0, Mapping) and type(ed0.get("start")) is int and type(ed0.get("end")) is int:
                src_b = str(rem_info.source_files[norm]["text"]).encode("utf-8")
                start, end = ed0["start"], ed0["end"]
                if 0 <= start <= end <= len(src_b):
                    s_ln = src_b[:start].count(b"\n") + 1
                    old_lines = str(ed0.get("old") or "").splitlines()
                    e_ln = s_ln + max(1, len(old_lines)) - 1
                    return norm, s_ln, e_ln

    return None, None, None


def _build_suggestion_block(
    *,
    exact_patch: Mapping[str, Any] | None,
    validation_status: str,
    primary_path: str | None,
    primary_start_line: int | None,
    primary_end_line: int | None,
    source_files: Mapping[str, Mapping[str, Any]] | None,
    dossier_sources: Sequence[Mapping[str, Any]],
) -> tuple[str, int, int, str] | None:
    if validation_status.lower() == "rejected" or not isinstance(exact_patch, Mapping):
        return None
    if exact_patch.get("schema") != EXACT_PATCH_SCHEMA:
        return None
    files = exact_patch.get("files")
    if not isinstance(files, Sequence) or isinstance(files, (str, bytes)) or len(files) != 1:
        return None
    file_row = files[0]
    if not isinstance(file_row, Mapping) or file_row.get("absence_proof") is True:
        return None
    edit_path = _try_normalize_repo_path(file_row.get("path"))
    if edit_path is None:
        return None
    if primary_path is not None and edit_path != primary_path:
        return None
    edits = file_row.get("edits")
    if not isinstance(edits, Sequence) or isinstance(edits, (str, bytes)) or len(edits) != 1:
        return None
    edit = edits[0]
    if not isinstance(edit, Mapping):
        return None
    start, end = edit.get("start"), edit.get("end")
    old, new = edit.get("old"), edit.get("new")
    if (
        type(start) is not int
        or type(end) is not int
        or start < 0
        or end <= start
        or not isinstance(old, str)
        or not isinstance(new, str)
        or old == new
        or len(old.encode("utf-8")) != end - start
    ):
        return None

    s_line: int | None = None
    e_line: int | None = None
    replacement_full: str | None = None
    had_trailing_nl = old.endswith("\n")

    if source_files and edit_path in source_files and isinstance(source_files[edit_path].get("text"), str):
        src_text = str(source_files[edit_path]["text"])
        src_bytes = src_text.encode("utf-8")
        before_sha = _clean_str(file_row.get("before_sha256"))
        if before_sha and hashlib.sha256(src_bytes).hexdigest() != before_sha:
            return None
        if end > len(src_bytes) or src_bytes[start:end] != old.encode("utf-8"):
            return None
        line_start_byte = 0 if start == 0 else (src_bytes.rfind(b"\n", 0, start) + 1)
        nl_search_from = end - 1 if old.endswith("\n") else end
        nl_pos = src_bytes.find(b"\n", nl_search_from)
        line_end_byte = len(src_bytes) if nl_pos == -1 else nl_pos + 1
        had_trailing_nl = src_bytes[line_end_byte - 1 : line_end_byte] == b"\n"
        reconstructed_bytes = (
            src_bytes[line_start_byte:start] + new.encode("utf-8") + src_bytes[end:line_end_byte]
        )
        try:
            reconstructed = reconstructed_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if had_trailing_nl and reconstructed != "" and not reconstructed.endswith("\n"):
            return None
        if not had_trailing_nl and reconstructed.endswith("\n"):
            return None
        s_line = src_bytes[:line_start_byte].count(b"\n") + 1
        e_line = src_bytes[:line_end_byte].count(b"\n") + (0 if had_trailing_nl else 1)
        if primary_start_line is not None and primary_end_line is not None:
            if e_line < primary_start_line or s_line > primary_end_line:
                return None
        replacement_full = reconstructed
    else:
        nl_ok = (old.endswith("\n") and (new == "" or new.endswith("\n"))) or (
            not old.endswith("\n") and not new.endswith("\n")
        )
        if not nl_ok:
            return None
        old_lines = old.splitlines()
        if not old_lines:
            return None
        for src in dossier_sources:
            if not isinstance(src, Mapping) or _try_normalize_repo_path(src.get("path")) != edit_path:
                continue
            ex_start = _pos_int(src.get("start_line"))
            excerpt = src.get("excerpt")
            if ex_start is None or not isinstance(excerpt, str) or not excerpt:
                continue
            ex_lines = excerpt.splitlines()
            for offset in range(len(ex_lines) - len(old_lines) + 1):
                if ex_lines[offset : offset + len(old_lines)] == old_lines:
                    cand_s = ex_start + offset
                    cand_e = cand_s + len(old_lines) - 1
                    if (
                        primary_start_line is None
                        or primary_end_line is None
                        or not (cand_e < primary_start_line or cand_s > primary_end_line)
                    ):
                        s_line, e_line = cand_s, cand_e
                        replacement_full = new
                        break
            if s_line is not None:
                break
        if s_line is None and primary_start_line is not None and primary_end_line is not None:
            if len(old_lines) == (primary_end_line - primary_start_line + 1):
                s_line, e_line = primary_start_line, primary_end_line
                replacement_full = new

    if s_line is None or e_line is None or replacement_full is None or e_line < s_line:
        return None

    if holds_hidden_part(replacement_full):
        return None  # the dossier's copy of the patch: one click would commit the placeholder

    if replacement_full == "":
        fence = "```"
        return edit_path, s_line, e_line, f"{fence}suggestion\n{fence}"

    body_text = (
        replacement_full[:-2]
        if replacement_full.endswith("\r\n")
        else (replacement_full[:-1] if replacement_full.endswith("\n") else replacement_full)
    )
    if redact_source_for_people(body_text) != body_text:
        return None  # a comment would show the credential, or commit its placeholder
    fence = _markdown_fence(body_text)
    return edit_path, s_line, e_line, f"{fence}suggestion\n{body_text}\n{fence}"


def _build_unified_diff(
    exact_patch: Mapping[str, Any] | None,
    source_files: Mapping[str, Mapping[str, Any]] | None,
    dossier: Mapping[str, Any] | None,
) -> str | None:
    if isinstance(exact_patch, Mapping) and exact_patch.get("schema") == EXACT_PATCH_SCHEMA:
        files = exact_patch.get("files")
        if isinstance(files, Sequence) and not isinstance(files, (str, bytes)) and files:
            rendered_files: list[str] = []
            for frow in files:
                if not isinstance(frow, Mapping):
                    continue
                fpath = _try_normalize_repo_path(frow.get("path")) or "unknown"
                edits = frow.get("edits")
                if not isinstance(edits, Sequence) or isinstance(edits, (str, bytes)) or not edits:
                    continue
                is_new = bool(frow.get("absence_proof") is True and frow.get("before_sha256") is None)
                from_hdr = "/dev/null" if is_new else f"a/{fpath}"
                to_hdr = f"b/{fpath}"
                if source_files and fpath in source_files and isinstance(source_files[fpath].get("text"), str):
                    before_bytes = str(source_files[fpath]["text"]).encode("utf-8")
                    after_bytes = before_bytes
                    valid_apply = True
                    for ed in reversed(edits):
                        if not isinstance(ed, Mapping):
                            valid_apply = False
                            break
                        st, en = ed.get("start"), ed.get("end")
                        old_s, new_s = ed.get("old"), ed.get("new")
                        if (
                            type(st) is not int
                            or type(en) is not int
                            or not isinstance(old_s, str)
                            or not isinstance(new_s, str)
                            or en > len(after_bytes)
                            or after_bytes[st:en] != old_s.encode("utf-8")
                        ):
                            valid_apply = False
                            break
                        after_bytes = after_bytes[:st] + new_s.encode("utf-8") + after_bytes[en:]
                    if valid_apply:
                        before_lines = before_bytes.decode("utf-8", "replace").splitlines()
                        after_lines = after_bytes.decode("utf-8", "replace").splitlines()
                        diff_lines = list(
                            difflib.unified_diff(
                                before_lines,
                                after_lines,
                                fromfile=from_hdr,
                                tofile=to_hdr,
                                n=3,
                                lineterm="",
                            )
                        )
                        if diff_lines:
                            rendered_files.append("\n".join(diff_lines))
                            continue
                hunks: list[str] = [f"--- {from_hdr}", f"+++ {to_hdr}"]
                for ed in edits:
                    if not isinstance(ed, Mapping):
                        continue
                    old_lines = str(ed.get("old") or "").splitlines()
                    new_lines = str(ed.get("new") or "").splitlines()
                    raw_hunk = list(difflib.unified_diff(old_lines, new_lines, n=3, lineterm=""))
                    hunks.extend(raw_hunk[2:])
                if len(hunks) > 2:
                    rendered_files.append("\n".join(hunks))
            if rendered_files:
                return "\n".join(rendered_files)

    if isinstance(dossier, Mapping):
        guide = dossier.get("remediation_guide")
        if isinstance(guide, Mapping):
            proposed_diff = guide.get("proposed_diff")
            if isinstance(proposed_diff, str) and proposed_diff.strip():
                return proposed_diff.strip()
    return None


def _format_validation_summary(
    validation_status: str,
    planning_status: str,
    patch_stops_repro: bool | None,
    poc_info: _PocInfo | None,
) -> str:
    effective = validation_status or (
        "proposal_only" if planning_status == "proposal_generated" else (planning_status or "not_available")
    )
    parts = [f"`{effective}`"]
    if patch_stops_repro is not None:
        parts.append(f"`patch_stops_repro={str(patch_stops_repro).lower()}`")
    if poc_info is not None:
        if poc_info.crash_reproduced is not None:
            parts.append(f"`poc_crash_reproduced={str(poc_info.crash_reproduced).lower()}`")
        elif poc_info.status:
            parts.append(f"`poc={poc_info.status}`")
    return " · ".join(parts)


def _render_inline_comment_body(record: Mapping[str, Any]) -> str:
    cwe_str = ", ".join(record["cwe_ids"]) if record["cwe_ids"] else "Unmapped"
    lines = [
        f"**[{record['severity'].upper()}] {record['title']}**",
        f"- **State**: `{record['state']}` | **CWE**: `{cwe_str}` | **Ship-block**: `{record['ship_block_status']}`",
        f"- **Claim**: `{record['claim_id']}` (`{record['finding_package_id']}`)",
        f"- **Validation**: {record['validation_badge']}",
        "",
        f"**Root cause**: {record['root_cause']}",
    ]
    if record["slim_command"]:
        cmd_fence = _markdown_fence(record["slim_command"])
        lines.extend([
            "",
            "**1-line slim reproducer**:",
            f"{cmd_fence}sh",
            record["slim_command"],
            cmd_fence,
        ])
    if record["suggestion_block"]:
        lines.extend([
            "",
            "**Proposed remediation**:",
            record["suggestion_block"],
        ])
    elif record["unified_diff"]:
        diff_fence = _markdown_fence(record["unified_diff"])
        lines.extend([
            "",
            "**Proposed remediation diff**:",
            f"{diff_fence}diff",
            record["unified_diff"],
            diff_fence,
        ])
    return "\n".join(lines)


def _escape_table_cell(text: str) -> str:
    return " ".join(text.replace("|", "\\|").splitlines()).strip()


def _render_review_body(
    *,
    run_id: str,
    report: Mapping[str, Any],
    all_records: Sequence[Mapping[str, Any]],
    inline_records: Sequence[Mapping[str, Any]],
    off_diff_records: Sequence[Mapping[str, Any]],
) -> str:
    posture = _as_map(report.get("executive_posture"))
    readiness = _clean_str(posture.get("release_readiness")) or _clean_str(
        _as_map(report.get("status")).get("publication")
    ) or "REVIEWED"
    lines = [
        f"## AppSec Review Summary (`{run_id}`)",
        "",
        f"- **Release readiness**: `{readiness}`",
        f"- **Confirmed findings**: `{len(all_records)}` (`{len(inline_records)}` inline on PR diff, "
        f"`{len(off_diff_records)}` off-diff)",
        "",
    ]
    if all_records:
        lines.extend([
            "| Severity | State | CWE | Location | Title | Validation | Placement |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        inline_ids = {rec["finding_package_id"] for rec in inline_records}
        for rec in all_records:
            cwe_cell = ", ".join(rec["cwe_ids"]) if rec["cwe_ids"] else "N/A"
            loc_cell = f"`{rec['location_display']}`"
            placement = "Inline" if rec["finding_package_id"] in inline_ids else "Off-diff (below)"
            lines.append(
                f"| `{rec['severity'].upper()}` | `{rec['state']}` | `{_escape_table_cell(cwe_cell)}` "
                f"| {loc_cell} | {_escape_table_cell(rec['title'])} | {rec['validation_badge']} | {placement} |"
            )
        lines.append("")
    else:
        lines.extend(["No confirmed findings were published for this run.", ""])

    if off_diff_records:
        lines.extend([
            "### Off-Diff Findings",
            "",
            "The following confirmed findings target lines outside the PR diff hunks and are included "
            "here so GitHub's review API receives only valid diff-anchored inline comments:",
            "",
        ])
        for rec in off_diff_records:
            cwe_str = ", ".join(rec["cwe_ids"]) if rec["cwe_ids"] else "Unmapped"
            lines.extend([
                f"#### [{rec['severity'].upper()}] {rec['title']}",
                f"- **Location**: `{rec['location_display']}` | **State**: `{rec['state']}` | **CWE**: `{cwe_str}`",
                f"- **Claim**: `{rec['claim_id']}` (`{rec['finding_package_id']}`) | **Ship-block**: `{rec['ship_block_status']}`",
                f"- **Validation**: {rec['validation_badge']}",
                f"- **Root cause**: {rec['root_cause']}",
            ])
            if rec["slim_command"]:
                cmd_fence = _markdown_fence(rec["slim_command"])
                lines.extend([
                    "",
                    "**1-line slim reproducer**:",
                    f"{cmd_fence}sh",
                    rec["slim_command"],
                    cmd_fence,
                ])
            if rec["unified_diff"]:
                diff_fence = _markdown_fence(rec["unified_diff"])
                lines.extend([
                    "",
                    "**Proposed remediation diff**:",
                    f"{diff_fence}diff",
                    rec["unified_diff"],
                    diff_fence,
                ])
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_issue_body(record: Mapping[str, Any], *, run_id: str) -> str:
    cwe_str = ", ".join(record["cwe_ids"]) if record["cwe_ids"] else "Unmapped"
    owasp_str = ", ".join(record["owasp_ids"]) if record["owasp_ids"] else "Unmapped"
    lines = [
        "## Summary",
        "",
        f"- **Run ID**: `{run_id}`",
        f"- **Severity**: `{record['severity'].upper()}`",
        f"- **State**: `{record['state']}`",
        f"- **Location**: `{record['location_display']}`",
        f"- **CWE**: `{cwe_str}`",
        f"- **OWASP Top 10 (2025)**: `{owasp_str}`",
        f"- **Claim ID**: `{record['claim_id']}`",
        f"- **Finding Package**: `{record['finding_package_id']}`",
        "",
        "## Root Cause & Invariant Analysis",
        "",
        record["root_cause"],
    ]
    if record["violated_invariant"]:
        lines.extend(["", f"- **Violated invariant**: {record['violated_invariant']}"])
    if record["corrected_invariant"]:
        lines.append(f"- **Corrected invariant**: {record['corrected_invariant']}")

    lines.extend([
        "",
        "## Threat-Model & Ship-Block Context",
        "",
        f"- **Ship-block status**: `{record['ship_block_status']}` (policy `{record['ship_block_policy']}`)",
        f"- **Ship-block reasons**: {', '.join(f'`{r}`' for r in record['ship_block_reasons']) if record['ship_block_reasons'] else '`none_recorded`'}",
        f"- **Security radar domain**: `{record['domain_id']}` ({record['domain_label']})",
    ])
    if record["chain_ids"]:
        lines.append(f"- **Participating attack chains**: {', '.join(f'`{cid}`' for cid in record['chain_ids'])}")
    else:
        lines.append("- **Participating attack chains**: `none`")

    lines.extend([
        "",
        "## Validation & Reproducer Posture",
        "",
        f"- **Posture**: {record['validation_badge']}",
    ])
    if record["slim_command"]:
        cmd_fence = _markdown_fence(record["slim_command"])
        lines.extend([
            "",
            "### Quick 1-Line Slim Reproducer",
            "",
            f"{cmd_fence}sh",
            record["slim_command"],
            cmd_fence,
        ])
    if record["unified_diff"]:
        diff_fence = _markdown_fence(record["unified_diff"])
        lines.extend([
            "",
            "## Proposed Remediation Patch",
            "",
            f"{diff_fence}diff",
            record["unified_diff"],
            diff_fence,
        ])
    if record["validation_checks"]:
        lines.extend(["", "### Verification Checks", ""])
        for chk in record["validation_checks"]:
            lines.append(f"- {chk}")

    return "\n".join(lines).rstrip() + "\n"


def _render_issues_markdown(run_id: str, issues: Sequence[Mapping[str, Any]]) -> str:
    lines = [
        f"# GitHub Security Issues Export (`{run_id}`)",
        "",
        f"Total confirmed findings: **{len(issues)}**",
        "",
    ]
    for idx, issue in enumerate(issues, start=1):
        labels_text = ", ".join(f"`{lbl}`" for lbl in issue["labels"])
        lines.extend([
            "---",
            "",
            f"## Issue {idx}: {issue['title']}",
            "",
            f"- **Labels**: {labels_text}",
            "",
            issue["body"].rstrip(),
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def _resolve_default_git_sha(run_root: Path) -> str | None:
    run_json = run_root / "run.json"
    if not run_json.is_file():
        return None
    try:
        meta = json.loads(run_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(meta, Mapping):
        cand = _clean_str(meta.get("target_git_sha"))
        if _GIT_SHA40_RE.fullmatch(cand):
            return cand.lower()
    return None


def export_github_bundle(
    run_root: Path,
    output_dir: Path | None = None,
    *,
    repo: str | None = None,
    commit_sha: str | None = None,
    ref: str | None = None,
    pr_number: int | None = None,
    changed_lines: Mapping[str, Collection[int]] | None = None,
) -> dict[str, Any]:
    """Export PR review comments, GitHub Issues, and Code Scanning SARIF upload payloads."""
    resolved_run_root = Path(run_root).resolve()
    if not resolved_run_root.is_dir():
        raise FileNotFoundError(f"run_root does not exist: {resolved_run_root}")

    if repo is not None:
        cleaned_repo = repo.strip()
        if not _REPO_RE.fullmatch(cleaned_repo):
            raise ValueError(f"repo must be in owner/repo format: {repo!r}")
    else:
        cleaned_repo = None

    if commit_sha is not None:
        cleaned_sha = commit_sha.strip()
        if not _COMMIT_SHA_RE.fullmatch(cleaned_sha):
            raise ValueError(f"commit_sha must be a hex commit identifier: {commit_sha!r}")
    else:
        cleaned_sha = None

    if ref is not None:
        cleaned_ref = ref.strip()
        if not cleaned_ref or any(ch in cleaned_ref for ch in ("\x00", "\r", "\n", " ", "\t")):
            raise ValueError(f"invalid git ref: {ref!r}")
    else:
        cleaned_ref = None

    if pr_number is not None and (type(pr_number) is not int or pr_number < 1):
        raise ValueError("pr_number must be a positive integer")

    normalized_diff_lines: dict[str, set[int]] | None = None
    if changed_lines is not None:
        normalized_diff_lines = {}
        for raw_file, raw_nums in changed_lines.items():
            norm_file = _normalize_repo_path(raw_file)
            bucket = normalized_diff_lines.setdefault(norm_file, set())
            for ln in raw_nums:
                if type(ln) is not int or ln < 1:
                    raise ValueError(f"changed_lines for {raw_file!r} must contain positive integers")
                bucket.add(ln)

    out_dir = (
        Path(output_dir).resolve()
        if output_dir is not None
        else (resolved_run_root / "exports" / "github")
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    report = _load_final_report(resolved_run_root)
    run_id = _clean_str(report.get("run_id")) or resolved_run_root.name

    existing_sarif = _load_existing_sarif(resolved_run_root)
    sarif_by_id, sarif_results_count = _index_sarif_results(
        existing_sarif[1] if existing_sarif is not None else None
    )
    dossiers_by_key = _load_dossiers(resolved_run_root, report)
    poc_by_key = _load_poc_info(resolved_run_root, report)
    remediation_by_key = _load_remediation_info(resolved_run_root, report, sarif_by_id)

    chains_by_claim: dict[str, list[str]] = {}
    chains_sec = report.get("attack_chains")
    if isinstance(chains_sec, Mapping):
        for ch in chains_sec.get("items") or ():
            if isinstance(ch, Mapping) and _clean_str(ch.get("status")) in _ACTIVE_CHAIN_STATUSES:
                ch_id = _clean_str(ch.get("chain_id"))
                for comp_cid in ch.get("component_claim_ids") or ():
                    if isinstance(comp_cid, str) and comp_cid and ch_id:
                        chains_by_claim.setdefault(comp_cid, []).append(ch_id)

    raw_findings = [
        item
        for item in (report.get("findings") or ())
        if isinstance(item, Mapping) and _clean_str(item.get("state") or "confirmed") == "confirmed"
    ]

    prepared_records: list[dict[str, Any]] = []
    sarif_fallback_inputs: list[dict[str, Any]] = []

    for idx, pkg in enumerate(raw_findings):
        fpkg_id = _clean_str(pkg.get("finding_package_id")) or f"finding-{idx + 1:04d}"
        claim_id = _clean_str(pkg.get("claim_id")) or f"claim-{idx + 1:04d}"
        title = _clean_str(pkg.get("title")) or fpkg_id
        state = _clean_str(pkg.get("state")) or "confirmed"

        dossier = dossiers_by_key.get(fpkg_id) or dossiers_by_key.get(claim_id)
        sarif_res = sarif_by_id.get(fpkg_id) or sarif_by_id.get(claim_id)
        poc_info = poc_by_key.get(claim_id) or poc_by_key.get(fpkg_id)
        rem_info = remediation_by_key.get(fpkg_id) or remediation_by_key.get(claim_id)

        ship_block = _as_map(pkg.get("ship_block"))
        sarif_props = _as_map(sarif_res.get("properties")) if isinstance(sarif_res, Mapping) else {}
        badge = _as_map(dossier.get("classification_badge")) if isinstance(dossier, Mapping) else {}
        severity = _normalize_severity(
            ship_block.get("technical_severity")
            or pkg.get("severity")
            or badge.get("severity")
            or sarif_props.get("severity")
        )
        ship_block_status = _clean_str(ship_block.get("status") or badge.get("ship_block_status")) or "not_recorded"
        ship_block_policy = _clean_str(ship_block.get("policy")) or "ship-block-policy/1"
        ship_block_reasons = [
            _clean_str(r)
            for r in (ship_block.get("reasons") or ())
            if _clean_str(r)
        ]

        cwe_ids = _extract_cwes(pkg, dossier, badge, sarif_props)
        dim_probe = dict(pkg)
        if cwe_ids and "weakness_cwe" not in dim_probe:
            dim_probe["weakness_cwe"] = cwe_ids[0]
        dim_key = dimension_of_package(dim_probe, dossier if isinstance(dossier, Mapping) else None)
        dim = _DIM_BY_KEY.get(dim_key) if dim_key else None
        domain_id = _clean_str(badge.get("radar_domain_id")) or (dim.domain_id if dim else "unclassified")
        domain_label = _clean_str(badge.get("radar_domain_label")) or (dim.label if dim else "Unclassified")

        owasp_set: set[str] = set()
        if _clean_str(badge.get("owasp_2025")) and _clean_str(badge.get("owasp_2025")) != "unmapped":
            owasp_set.add(_clean_str(badge.get("owasp_2025")))
        for raw_owasp in (sarif_props.get("owasp_2025") or ()):
            if isinstance(raw_owasp, str) and raw_owasp.strip():
                owasp_set.add(raw_owasp.strip())
        for cwe in cwe_ids:
            mapped_owasp = owasp_of_cwe_or_domain(int(cwe.split("-", 1)[1]), domain_id)
            if mapped_owasp:
                owasp_set.add(mapped_owasp)
        if not owasp_set:
            fallback_owasp = owasp_of_cwe_or_domain(None, domain_id)
            if fallback_owasp:
                owasp_set.add(fallback_owasp)
        owasp_ids = sorted(owasp_set)

        src_path, s_line, e_line = _resolve_primary_location(pkg, dossier, sarif_res, rem_info)

        dossier_sources = (
            list(dossier.get("sources") or ())
            if isinstance(dossier, Mapping) and isinstance(dossier.get("sources"), Sequence)
            else []
        )
        exact_patch = rem_info.exact_patch if rem_info is not None else None
        if exact_patch is None and isinstance(dossier, Mapping):
            for rem_entry in dossier.get("remediation") or ():
                if isinstance(rem_entry, Mapping) and isinstance(rem_entry.get("patch"), Mapping):
                    p_cand = rem_entry["patch"]
                    if p_cand.get("schema") == EXACT_PATCH_SCHEMA:
                        exact_patch = p_cand
                        break

        val_status = _clean_str(rem_info.validation_status) if rem_info is not None else ""
        plan_status = _clean_str(rem_info.planning_status) if rem_info is not None else ""
        if not val_status and isinstance(dossier, Mapping):
            guide_tier = _clean_str((dossier.get("remediation_guide") or {}).get("validation_tier"))
            if guide_tier and guide_tier != "not_available":
                val_status = guide_tier

        suggestion_info = _build_suggestion_block(
            exact_patch=exact_patch,
            validation_status=val_status,
            primary_path=src_path,
            primary_start_line=s_line,
            primary_end_line=e_line,
            source_files=rem_info.source_files if rem_info is not None else None,
            dossier_sources=dossier_sources,
        )

        comment_path = src_path
        comment_start_line = s_line
        comment_end_line = e_line
        suggestion_block: str | None = None
        if suggestion_info is not None:
            comment_path, comment_start_line, comment_end_line, suggestion_block = suggestion_info

        unified_diff = _build_unified_diff(
            exact_patch,
            rem_info.source_files if rem_info is not None else None,
            dossier,
        )
        if unified_diff is not None:
            unified_diff = redact_diff_for_people(unified_diff)

        violated_inv = (
            (_clean_str(rem_info.violated_invariant) if rem_info is not None else "")
            or _clean_str(((dossier or {}).get("remediation_guide") or {}).get("violated_invariant"))
        )
        if violated_inv == "Not recorded in upstream remediation plan.":
            violated_inv = ""
        corrected_inv = (
            (_clean_str(rem_info.corrected_invariant) if rem_info is not None else "")
            or _clean_str(((dossier or {}).get("remediation_guide") or {}).get("corrected_invariant"))
        )
        if corrected_inv == "Not recorded in upstream remediation plan.":
            corrected_inv = ""

        sarif_msg = (
            _clean_str((sarif_res.get("message") or {}).get("text"))
            if isinstance(sarif_res, Mapping) and isinstance(sarif_res.get("message"), Mapping)
            else ""
        )
        root_cause = (
            _clean_str((dossier or {}).get("statement"))
            or violated_inv
            or _clean_str(pkg.get("description") or pkg.get("summary"))
            or (sarif_msg if sarif_msg and sarif_msg != title else "")
            or title
        )

        patch_stops_repro = rem_info.patch_stops_repro if rem_info is not None else None
        validation_badge = _format_validation_summary(
            val_status,
            plan_status,
            patch_stops_repro,
            poc_info,
        )

        if comment_path is not None and comment_start_line is not None and comment_end_line is not None:
            loc_display = (
                f"{comment_path}:{comment_start_line}"
                if comment_start_line == comment_end_line
                else f"{comment_path}:{comment_start_line}-{comment_end_line}"
            )
        else:
            loc_display = "location_unmapped"

        val_checks = list(rem_info.validation_checks) if rem_info is not None and rem_info.validation_checks else []
        if not val_checks and isinstance(dossier, Mapping):
            raw_chk = ((dossier.get("remediation_guide") or {}).get("verification_checklist")) or ()
            val_checks = [_clean_str(c) for c in raw_chk if _clean_str(c)]

        prepared_records.append({
            "finding_package_id": fpkg_id,
            "claim_id": claim_id,
            "title": title,
            "state": state,
            "severity": severity,
            "severity_rank": _SEVERITY_ORDER.get(severity, 5),
            "cwe_ids": cwe_ids,
            "owasp_ids": owasp_ids,
            "domain_id": domain_id,
            "domain_label": domain_label,
            "ship_block_status": ship_block_status,
            "ship_block_policy": ship_block_policy,
            "ship_block_reasons": ship_block_reasons,
            "chain_ids": sorted(set(chains_by_claim.get(claim_id, ()))),
            "path": comment_path,
            "start_line": comment_start_line,
            "end_line": comment_end_line,
            "location_display": loc_display,
            "root_cause": root_cause,
            "violated_invariant": violated_inv,
            "corrected_invariant": corrected_inv,
            "slim_command": poc_info.slim_command if poc_info is not None else "",
            "validation_status": val_status or plan_status or "not_available",
            "patch_stops_repro": patch_stops_repro,
            "validation_badge": validation_badge,
            "suggestion_block": suggestion_block,
            "unified_diff": unified_diff,
            "validation_checks": val_checks,
        })

        if comment_path is not None and comment_start_line is not None and severity != "unrated":
            sarif_fallback_inputs.append({
                "finding_package_id": fpkg_id,
                "claim_id": claim_id,
                "title": title,
                "description": root_cause,
                "severity": severity,
                "cwe_ids": cwe_ids,
                "path": comment_path,
                "start_line": comment_start_line,
                "end_line": comment_end_line,
            })

    prepared_records.sort(
        key=lambda rec: (rec["severity_rank"], rec["finding_package_id"], rec["claim_id"])
    )

    if existing_sarif is not None:
        sarif_bytes = existing_sarif[0]
    else:
        bundle = export_sarif_bundle(sarif_fallback_inputs, run_id=run_id)
        sarif_bytes = bundle.sarif_bytes
        _, sarif_results_count = _index_sarif_results(bundle.sarif_log)

    inline_records: list[dict[str, Any]] = []
    off_diff_records: list[dict[str, Any]] = []
    for rec in prepared_records:
        c_path, c_start, c_end = rec["path"], rec["start_line"], rec["end_line"]
        if c_path is None or c_start is None or c_end is None:
            off_diff_records.append(rec)
            continue
        if normalized_diff_lines is not None:
            file_diff = normalized_diff_lines.get(c_path, set())
            if not all(ln in file_diff for ln in range(c_start, c_end + 1)):
                off_diff_records.append(rec)
                continue
        inline_records.append(rec)

    inline_comments: list[dict[str, Any]] = []
    suggestions_generated = 0
    for rec in sorted(
        inline_records,
        key=lambda r: (r["path"], r["end_line"], r["start_line"], r["finding_package_id"]),
    ):
        if rec["suggestion_block"] is not None:
            suggestions_generated += 1
        comment_obj: dict[str, Any] = {
            "path": rec["path"],
            "line": int(rec["end_line"]),
            "side": "RIGHT",
            "body": _render_inline_comment_body(rec),
        }
        if int(rec["start_line"]) < int(rec["end_line"]):
            comment_obj["start_line"] = int(rec["start_line"])
            comment_obj["start_side"] = "RIGHT"
        inline_comments.append(comment_obj)

    review_body = _render_review_body(
        run_id=run_id,
        report=report,
        all_records=prepared_records,
        inline_records=inline_records,
        off_diff_records=off_diff_records,
    )
    pr_review_payload: dict[str, Any] = {
        "event": "COMMENT",
        "body": review_body,
        "comments": inline_comments,
    }
    if cleaned_sha is not None:
        pr_review_payload["commit_id"] = cleaned_sha

    issues_payload: list[dict[str, Any]] = []
    for rec in prepared_records:
        cwe_prefix = f"[{rec['cwe_ids'][0]}]" if rec["cwe_ids"] else ""
        raw_issue_title = f"[{rec['severity'].upper()}]{cwe_prefix} {rec['title']}"
        issue_title = " ".join(raw_issue_title.splitlines())[:240]
        labels: list[str] = ["security", f"severity:{rec['severity']}"]
        if rec["ship_block_status"] in {"ship_blocking", "ship_blocking_pending_distinct_verification"}:
            labels.append("ship-blocking")
        for cwe in rec["cwe_ids"]:
            labels.append(cwe.lower())
        dedup_labels = list(dict.fromkeys(labels))
        issues_payload.append({
            "title": issue_title,
            "labels": dedup_labels,
            "severity": rec["severity"],
            "claim_id": rec["claim_id"],
            "finding_package_id": rec["finding_package_id"],
            "cwe_ids": list(rec["cwe_ids"]),
            "body": _render_issue_body(rec, run_id=run_id),
        })

    issues_markdown_bytes = _render_issues_markdown(run_id, issues_payload).encode("utf-8")

    effective_repo = cleaned_repo or REPO_PLACEHOLDER
    effective_pr = str(pr_number) if pr_number is not None else PR_NUMBER_PLACEHOLDER
    inferred_sha = cleaned_sha or _resolve_default_git_sha(resolved_run_root)
    effective_commit_sha = inferred_sha or COMMIT_SHA_PLACEHOLDER
    effective_ref = (
        cleaned_ref
        or (f"refs/pull/{pr_number}/head" if pr_number is not None else REF_PLACEHOLDER)
    )

    compressed_sarif = gzip.compress(sarif_bytes, mtime=0)
    encoded_sarif = base64.b64encode(compressed_sarif).decode("ascii")
    sarif_upload_payload = {
        "commit_sha": effective_commit_sha,
        "ref": effective_ref,
        "sarif": encoded_sarif,
        "tool_name": "appsec-review",
    }

    pr_comments_path = out_dir / PR_REVIEW_COMMENTS_FILENAME
    issues_json_path = out_dir / ISSUES_JSON_FILENAME
    issues_md_path = out_dir / ISSUES_MARKDOWN_FILENAME
    sarif_upload_path = out_dir / SARIF_UPLOAD_FILENAME
    sarif_out_path = out_dir / SARIF_FILENAME
    manifest_path = out_dir / MANIFEST_FILENAME

    pr_bytes, pr_sha = _atomic_pretty_json(pr_comments_path, pr_review_payload)
    issues_json_bytes, issues_json_sha = _atomic_pretty_json(issues_json_path, issues_payload)
    issues_md_sha = _atomic_raw_bytes(issues_md_path, issues_markdown_bytes)
    sarif_upload_bytes, sarif_upload_sha = _atomic_pretty_json(sarif_upload_path, sarif_upload_payload)
    sarif_sha = _atomic_raw_bytes(sarif_out_path, sarif_bytes)

    placeholders: list[str] = []
    if cleaned_repo is None:
        placeholders.append(REPO_PLACEHOLDER)
    if pr_number is None:
        placeholders.append(PR_NUMBER_PLACEHOLDER)
    if inferred_sha is None:
        placeholders.append(COMMIT_SHA_PLACEHOLDER)
    if cleaned_ref is None and pr_number is None:
        placeholders.append(REF_PLACEHOLDER)

    repo_arg = effective_repo if cleaned_repo is not None else shlex.quote(effective_repo)
    pr_endpoint = f"repos/{effective_repo}/pulls/{effective_pr}/reviews"
    sarif_endpoint = f"repos/{effective_repo}/code-scanning/sarifs"
    gh_pr_review_command = (
        f"gh api --method POST {shlex.quote(pr_endpoint)} "
        f"--input {shlex.quote(str(pr_comments_path))}"
    )
    gh_sarif_upload_command = (
        f"gh api --method POST {shlex.quote(sarif_endpoint)} "
        f"--input {shlex.quote(str(sarif_upload_path))}"
    )
    gh_issue_create_commands: list[str] = []
    for idx, issue in enumerate(issues_payload):
        label_args = " ".join(f"--label {shlex.quote(lbl)}" for lbl in issue["labels"])
        gh_issue_create_commands.append(
            f"jq -r '.[{idx}].body' {shlex.quote(str(issues_json_path))} | "
            f"gh issue create --repo {repo_arg} --title {shlex.quote(issue['title'])} "
            f"{label_args} --body-file -"
        )

    files_manifest = {
        PR_REVIEW_COMMENTS_FILENAME: {
            "path": str(pr_comments_path),
            "sha256": pr_sha,
            "size_bytes": len(pr_bytes),
        },
        ISSUES_JSON_FILENAME: {
            "path": str(issues_json_path),
            "sha256": issues_json_sha,
            "size_bytes": len(issues_json_bytes),
        },
        ISSUES_MARKDOWN_FILENAME: {
            "path": str(issues_md_path),
            "sha256": issues_md_sha,
            "size_bytes": len(issues_markdown_bytes),
        },
        SARIF_UPLOAD_FILENAME: {
            "path": str(sarif_upload_path),
            "sha256": sarif_upload_sha,
            "size_bytes": len(sarif_upload_bytes),
        },
        SARIF_FILENAME: {
            "path": str(sarif_out_path),
            "sha256": sarif_sha,
            "size_bytes": len(sarif_bytes),
        },
    }

    gh_commands = {
        "gh_pr_review_command": gh_pr_review_command,
        "gh_sarif_upload_command": gh_sarif_upload_command,
        "gh_issue_create_commands": gh_issue_create_commands,
        "placeholders": placeholders,
    }

    manifest: dict[str, Any] = {
        "schema": SCHEMA,
        "run_id": run_id,
        "output_dir": str(out_dir),
        "target": {
            "repo": effective_repo,
            "pr_number": pr_number,
            "commit_sha": effective_commit_sha,
            "ref": effective_ref,
            "diff_filtered": normalized_diff_lines is not None,
        },
        "counts": {
            "confirmed_findings": len(prepared_records),
            "inline_comments": len(inline_comments),
            "off_diff_findings": len(off_diff_records),
            "issues": len(issues_payload),
            "sarif_results": sarif_results_count,
            "suggestions_generated": suggestions_generated,
        },
        "files": files_manifest,
        "gh_commands": gh_commands,
        "gh_pr_review_command": gh_pr_review_command,
        "gh_sarif_upload_command": gh_sarif_upload_command,
        "gh_issue_create_commands": gh_issue_create_commands,
    }
    _atomic_pretty_json(manifest_path, manifest)
    return manifest


__all__ = [
    "COMMIT_SHA_PLACEHOLDER",
    "ISSUES_JSON_FILENAME",
    "ISSUES_MARKDOWN_FILENAME",
    "MANIFEST_FILENAME",
    "PR_NUMBER_PLACEHOLDER",
    "PR_REVIEW_COMMENTS_FILENAME",
    "REF_PLACEHOLDER",
    "REPO_PLACEHOLDER",
    "SARIF_FILENAME",
    "SARIF_UPLOAD_FILENAME",
    "SCHEMA",
    "export_github_bundle",
]
