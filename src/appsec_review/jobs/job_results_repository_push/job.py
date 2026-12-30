"""``job_results_repository_push``: terminal export of sealed run artifacts to ``william-sollers_xbox/``."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from appsec_review.interchange import CoverageDisposition, ProducerStatus
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB,
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
    PUBLICATION_GATE_DECISIONS,
    RESULTS_REPOSITORY_PUSH_RECEIPT,
)
from appsec_review.runtime import Job, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import completed_instances, unseal_tree
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256

from .settings import (
    ALLOWED_REPOSITORY_OWNER,
    ALLOWED_REPOSITORY_RE,
    ResultsRepositoryPushSettings,
    validate_allowed_repository,
)

JOB_ID = "job_results_repository_push"
SCHEMA = "appsec-review/results-repository-push/1"
EXPORT_MANIFEST_SCHEMA = "appsec-review/results-repository-export-manifest/1"
RECEIPT_FILENAME = "results-repository-push.json"
EXPORT_MANIFEST_FILENAME = "export-manifest.json"
GITHUB_API_ORIGIN = "https://api.github.com"

PRODUCES = (RESULTS_REPOSITORY_PUSH_RECEIPT,)
CONSUMES = (
    PUBLICATION_GATE_DECISIONS,
    FINAL_REPORT_PUBLICATIONS,
    FINAL_REPORT_SARIF,
    FINAL_REPORT_SARIF_ACCOUNTING,
)
SCHEDULE_AFTER = (
    "job_detailed_finding_report",
    "job_dossier_publication",
    "job_openvex_export",
    "job_threat_model_report",
    "job_remediation_validation",
)
TOPOLOGY: Mapping[str, tuple[str, ...]] = {
    "publish": ("push_results",),
}

REQUIRED_EXPORT_JOBS = (
    "job_final_publication_gate",
    "job_final_report_publication",
)
OPTIONAL_EXPORT_JOBS = (
    "job_detailed_finding_report",
    "job_dossier_publication",
    "job_openvex_export",
    "job_threat_model_report",
)
OPTIONAL_RUN_FILES = (
    "data/configuration/manifest.json",
    "data/telemetry/monitor/snapshot.json",
)
_ALREADY_COMPRESSED_SUFFIXES = frozenset({".gz", ".zst", ".xz", ".bz2", ".zip", ".7z", ".png", ".jpg"})

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_EMPTY_CLONE_PATTERNS = (
    "remote branch",
    "couldn't find remote ref",
    "could not find remote branch",
    "empty repository",
    "does not match any",
    "reference is not a tree",
)
_HARD_CLONE_ERROR_PATTERNS = (
    "authentication failed",
    "could not read username",
    "terminal prompts disabled",
    "permission to ",
    "denied to ",
    "repository not found",
    "could not resolve host",
    "unable to access",
    "the requested url returned error: 401",
    "the requested url returned error: 403",
    "the requested url returned error: 404",
)

GitRunner = Callable[..., subprocess.CompletedProcess[str]]
HttpRequester = Callable[[str, str, bytes | None, Mapping[str, str], int], tuple[int, bytes]]


def _default_git_runner(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        cwd=str(cwd),
        env=dict(env),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _default_http_requester(
    method: str,
    url: str,
    body: bytes | None,
    headers: Mapping[str, str],
    timeout: int,
) -> tuple[int, bytes]:
    if not url.startswith(f"{GITHUB_API_ORIGIN}/repos/{ALLOWED_REPOSITORY_OWNER}/"):
        raise ValueError("results_repository_push refuses HTTP requests outside william-sollers_xbox/")
    req = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as err:
        payload = err.read() if hasattr(err, "read") else b""
        return int(err.code), payload


def _validate_safe_segment(value: Any, label: str) -> str:
    if not isinstance(value, str) or _SAFE_SEGMENT_RE.fullmatch(value) is None or ".." in value:
        raise ValueError(f"invalid {label} for results_repository_push: {value!r}")
    return value


def _redact_secrets(text: str, secrets: Sequence[str]) -> str:
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    redacted = re.sub(
        r"(?i)(authorization\s*:\s*(?:basic|bearer|token)\s+)[A-Za-z0-9+/=._-]+",
        r"\1[REDACTED]",
        redacted,
    )
    return redacted


def _resolve_product_slug(run_root: Path) -> str | None:
    for rel in ("data/configuration/resolved.json", "data/configuration/manifest.json"):
        cfg_file = run_root / rel
        if cfg_file.is_symlink() or not cfg_file.is_file():
            continue
        try:
            doc = json.loads(cfg_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(doc, Mapping):
            continue
        cand = doc.get("product")
        if not cand and isinstance(doc.get("selection"), Mapping):
            cand = doc["selection"].get("product")
        if isinstance(cand, str) and cand.strip():
            return _validate_safe_segment(cand.strip(), "product")
    return None


def _ensure_no_symlinks_along(base_root: Path, rel_posix: str) -> Path:
    cur = base_root
    for part in rel_posix.split("/"):
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"symlink refused in results_repository_push: {rel_posix}")
    return cur


def _assert_no_symlinks_in_tree(directory: Path, run_real: Path) -> None:
    if directory.is_symlink():
        raise ValueError(f"symlinked directory refused in results_repository_push: {directory}")
    if not directory.exists():
        return
    resolved = directory.resolve()
    if resolved != run_real and run_real not in resolved.parents:
        raise ValueError(f"directory escapes run root: {directory}")
    for root_str, dirnames, filenames in os.walk(directory, topdown=True, followlinks=False):
        root_path = Path(root_str)
        for dname in dirnames:
            dpath = root_path / dname
            if dpath.is_symlink():
                raise ValueError(f"symlinked subdirectory refused in results_repository_push: {dpath}")
        for fname in filenames:
            fpath = root_path / fname
            if fpath.is_symlink():
                raise ValueError(f"symlinked file refused in results_repository_push: {fpath}")


def _collect_verified_files(
    job_ctx: JobContext,
    settings: ResultsRepositoryPushSettings,
    archive_subpath: str,
) -> tuple[list[tuple[str, bytes]], list[dict[str, Any]], list[dict[str, Any]], list[str], int]:
    """Return ``(staged_payloads, exported_files, omitted_oversize, gap_messages, total_bytes)``."""
    run_root = Path(job_ctx.run_root)
    if run_root.is_symlink():
        raise ValueError("symlinked run_root refused in results_repository_push")
    run_real = run_root.resolve()
    discovered: dict[str, Path] = {}

    for producer_job in (*REQUIRED_EXPORT_JOBS, *OPTIONAL_EXPORT_JOBS):
        instances = completed_instances(run_root, producer_job)
        if not instances:
            if producer_job in REQUIRED_EXPORT_JOBS:
                raise FileNotFoundError(
                    f"required upstream {producer_job} has no completed current/ instance"
                )
            continue
        declared_artifacts = ARTIFACTS_BY_JOB.get(producer_job, ())
        for instance_name, attempt_dir, _status in instances:
            out_dir = attempt_dir / "out"
            _assert_no_symlinks_in_tree(out_dir, run_real)
            if not out_dir.is_dir():
                continue
            for artifact in declared_artifacts:
                art_dir = out_dir / artifact.name
                if not art_dir.is_dir():
                    continue
                for dirpath_str, _dirnames, filenames in os.walk(art_dir, topdown=True, followlinks=False):
                    dirpath = Path(dirpath_str)
                    for fname in sorted(filenames):
                        src_file = dirpath / fname
                        rel_inside_art = src_file.relative_to(art_dir).as_posix()
                        canonical_rel = (
                            f"jobs/{producer_job}/{instance_name}/current/out/"
                            f"{artifact.name}/{rel_inside_art}"
                        )
                        discovered[canonical_rel] = src_file

    for optional_rel in OPTIONAL_RUN_FILES:
        candidate = _ensure_no_symlinks_along(run_root, optional_rel)
        if not candidate.exists():
            continue
        st = candidate.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"non-regular file refused in results_repository_push: {optional_rel}")
        if run_real not in candidate.resolve().parents:
            raise ValueError(f"run file escapes run root: {optional_rel}")
        discovered[optional_rel] = candidate

    ordered_items = sorted(discovered.items(), key=lambda pair: pair[0])
    if len(ordered_items) > settings.max_files:
        raise ValueError(
            f"results_repository_push staged file count ({len(ordered_items)}) "
            f"exceeds max_files ({settings.max_files})"
        )

    exported_files: list[dict[str, Any]] = []
    omitted_oversize: list[dict[str, Any]] = []
    staged_payloads: list[tuple[str, bytes]] = []
    gap_messages: list[str] = []
    total_bytes = 0

    for rel_posix, src_path in ordered_items:
        st = src_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"symlink or non-regular file refused: {rel_posix}")
        raw_bytes = src_path.read_bytes()
        if len(raw_bytes) != int(st.st_size):
            raise ValueError(f"staged file changed during export: {rel_posix}")
        orig_sha = hashlib.sha256(raw_bytes).hexdigest()
        orig_size = len(raw_bytes)

        effective_rel = rel_posix
        effective_bytes = raw_bytes
        effective_sha = orig_sha
        extra_meta: dict[str, Any] = {}

        if orig_size > settings.max_single_file_bytes:
            suffix = PurePosixPath(rel_posix).suffix.lower()
            compressed: bytes | None = None
            if suffix not in _ALREADY_COMPRESSED_SUFFIXES:
                compressed = gzip.compress(raw_bytes, compresslevel=6, mtime=0)
            if compressed is not None and len(compressed) <= settings.max_single_file_bytes:
                effective_rel = f"{rel_posix}.gz"
                effective_bytes = compressed
                effective_sha = hashlib.sha256(compressed).hexdigest()
                extra_meta = {
                    "compressed_gzip": True,
                    "original_path": rel_posix,
                    "original_size_bytes": orig_size,
                    "original_sha256": orig_sha,
                }
                gap_messages.append(
                    f"oversize_file_compressed_gzip: {rel_posix} ({orig_size} bytes -> {len(compressed)} bytes)"
                )
            else:
                omitted_oversize.append({
                    "path": rel_posix,
                    "size_bytes": orig_size,
                    "sha256": orig_sha,
                    "max_single_file_bytes": settings.max_single_file_bytes,
                })
                gap_messages.append(
                    f"oversize_file_omitted: {rel_posix} ({orig_size} bytes > "
                    f"max_single_file_bytes={settings.max_single_file_bytes})"
                )
                continue

        eff_size = len(effective_bytes)
        if total_bytes + eff_size > settings.max_total_bytes:
            raise ValueError(
                f"results_repository_push staged bytes ({total_bytes + eff_size}) "
                f"exceed max_total_bytes ({settings.max_total_bytes})"
            )
        total_bytes += eff_size
        staged_payloads.append((effective_rel, effective_bytes))
        exported_files.append({
            "path": effective_rel,
            "archive_path": f"{archive_subpath}/{effective_rel}",
            "size_bytes": eff_size,
            "sha256": effective_sha,
            **extra_meta,
        })

    return staged_payloads, exported_files, omitted_oversize, gap_messages, total_bytes


def _is_empty_remote_clone_failure(proc: subprocess.CompletedProcess[str]) -> bool:
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
    if any(marker in combined for marker in _HARD_CLONE_ERROR_PATTERNS):
        return False
    if any(marker in combined for marker in _EMPTY_CLONE_PATTERNS):
        return True
    return False


def _cleanup_temp_tree(path: Path) -> None:
    if not path.exists():
        return
    unseal_tree(path)
    shutil.rmtree(path, ignore_errors=True)


def _publish_via_github_api(
    *,
    repository: str,
    branch: str,
    archive_subpath: str,
    staged_payloads: Sequence[tuple[str, bytes]],
    manifest_bytes: bytes,
    token: str,
    timeout_seconds: int,
    requester: HttpRequester,
    secrets_to_redact: Sequence[str],
) -> str:
    validate_allowed_repository(repository, enabled=True)
    if not repository.startswith(f"{ALLOWED_REPOSITORY_OWNER}/"):
        raise ValueError("results_repository_push refuses destinations outside william-sollers_xbox/")
    if not token:
        raise RuntimeError(
            "results_repository_push requires a non-empty GitHub token in the configured token_env"
        )
    api_base = f"{GITHUB_API_ORIGIN}/repos/{repository}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
        "User-Agent": "appsec-review-results-push/1",
    }
    quoted_branch = urllib.parse.quote(branch, safe="/")

    def call_json(
        method: str,
        subpath: str,
        payload: Mapping[str, Any] | None = None,
        *,
        allow_statuses: Sequence[int] = (200, 201),
    ) -> tuple[int, dict[str, Any]]:
        url = f"{api_base}{subpath}"
        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        last_status = 0
        last_bytes = b""
        for attempt in range(3):
            last_status, last_bytes = requester(method, url, raw_body, headers, timeout_seconds)
            if last_status in allow_statuses:
                doc = json.loads(last_bytes.decode("utf-8")) if last_bytes else {}
                return last_status, doc if isinstance(doc, dict) else {}
            if last_status in (429, 502, 503, 504) and attempt < 2:
                time.sleep(0.5 * (attempt + 1))
                continue
            break
        preview = _redact_secrets(last_bytes.decode("utf-8", errors="replace").strip(), secrets_to_redact)[:512]
        raise RuntimeError(
            f"results_repository_push GitHub API {method} {subpath} returned HTTP {last_status}"
            + (f": {preview}" if preview else "")
        )

    manifest_repo_path = f"{archive_subpath}/{EXPORT_MANIFEST_FILENAME}"
    status, ref_doc = call_json(
        "GET", f"/git/ref/heads/{quoted_branch}", allow_statuses=(200, 404, 409)
    )
    parent_sha: str | None = None
    if status == 200:
        parent_sha = str(((ref_doc.get("object") or {}).get("sha") or "")).strip().lower()
    elif status in (404, 409):
        # Empty repository or new branch: check if default branch exists when status == 404, else bootstrap via Contents API
        if status == 404:
            repo_status, repo_doc = call_json("GET", "", allow_statuses=(200,))
            default_branch = str(repo_doc.get("default_branch") or "main")
            def_status, def_ref = call_json(
                "GET",
                f"/git/ref/heads/{urllib.parse.quote(default_branch, safe='/')}",
                allow_statuses=(200, 404, 409),
            )
            if def_status == 200:
                base_sha = str(((def_ref.get("object") or {}).get("sha") or "")).strip().lower()
                call_json(
                    "POST",
                    "/git/refs",
                    {"ref": f"refs/heads/{branch}", "sha": base_sha},
                    allow_statuses=(201,),
                )
                parent_sha = base_sha
        if parent_sha is None:
            quoted_manifest = urllib.parse.quote(manifest_repo_path, safe="/")
            _, boot_doc = call_json(
                "PUT",
                f"/contents/{quoted_manifest}",
                {
                    "message": f"Initialize review results archive for {archive_subpath}",
                    "content": base64.b64encode(manifest_bytes).decode("ascii"),
                    "branch": branch,
                },
                allow_statuses=(200, 201),
            )
            boot_sha = str(((boot_doc.get("commit") or {}).get("sha") or "")).strip().lower()
            if _COMMIT_SHA_RE.fullmatch(boot_sha) is None:
                raise RuntimeError("results_repository_push initial Contents API commit returned no valid SHA")
            if not staged_payloads:
                return boot_sha
            parent_sha = boot_sha

    if not parent_sha or _COMMIT_SHA_RE.fullmatch(parent_sha) is None:
        raise RuntimeError("results_repository_push could not resolve parent commit SHA on target branch")

    all_items: list[tuple[str, bytes]] = [
        *((f"{archive_subpath}/{rel_posix}", data) for rel_posix, data in staged_payloads),
        (manifest_repo_path, manifest_bytes),
    ]
    blob_entries: list[dict[str, str]] = []
    for repo_path, data in all_items:
        _, blob_doc = call_json(
            "POST",
            "/git/blobs",
            {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"},
            allow_statuses=(201,),
        )
        blob_sha = str(blob_doc.get("sha") or "").strip().lower()
        if _COMMIT_SHA_RE.fullmatch(blob_sha) is None:
            raise RuntimeError(f"results_repository_push blob upload failed for {repo_path}")
        blob_entries.append({
            "path": repo_path,
            "mode": "100644",
            "type": "blob",
            "sha": blob_sha,
        })

    cur_parent = parent_sha
    for _optimistic in range(3):
        _, commit_info = call_json("GET", f"/git/commits/{cur_parent}", allow_statuses=(200,))
        base_tree_sha = str(((commit_info.get("tree") or {}).get("sha") or "")).strip().lower()
        if _COMMIT_SHA_RE.fullmatch(base_tree_sha) is None:
            raise RuntimeError("results_repository_push parent commit lacks a valid tree SHA")
        _, tree_doc = call_json(
            "POST",
            "/git/trees",
            {"base_tree": base_tree_sha, "tree": blob_entries},
            allow_statuses=(201,),
        )
        new_tree_sha = str(tree_doc.get("sha") or "").strip().lower()
        if new_tree_sha == base_tree_sha:
            return cur_parent
        _, new_commit_doc = call_json(
            "POST",
            "/git/commits",
            {
                "message": f"Publish review results for {archive_subpath}",
                "tree": new_tree_sha,
                "parents": [cur_parent],
            },
            allow_statuses=(201,),
        )
        new_commit_sha = str(new_commit_doc.get("sha") or "").strip().lower()
        if _COMMIT_SHA_RE.fullmatch(new_commit_sha) is None:
            raise RuntimeError("results_repository_push commit creation returned an invalid SHA")
        upd_status, _ = call_json(
            "PATCH",
            f"/git/refs/heads/{quoted_branch}",
            {"sha": new_commit_sha, "force": False},
            allow_statuses=(200, 422),
        )
        if upd_status == 200:
            return new_commit_sha
        _, refreshed = call_json("GET", f"/git/ref/heads/{quoted_branch}", allow_statuses=(200,))
        cur_parent = str(((refreshed.get("object") or {}).get("sha") or "")).strip().lower()
    raise RuntimeError("results_repository_push failed to advance branch ref after concurrent updates")


def _validate_config(context: JobContext, _result: Mapping[str, Any] | None) -> None:
    ResultsRepositoryPushSettings.from_mapping(context.config.settings)
    if context.config.steps:
        if tuple(context.config.steps) != tuple(TOPOLOGY) or any(
            tuple(context.config.step(step).tasks) != tasks for step, tasks in TOPOLOGY.items()
        ):
            raise ValueError("results_repository_push topology differs from central configuration")


def _validate_output(context: JobContext, result: Mapping[str, Any] | None) -> None:
    if result is None or result.get("status") == ProducerStatus.FAILED.value:
        return
    outputs = result.get("outputs") if isinstance(result.get("outputs"), Mapping) else {}
    unit_out = outputs.get("publish.push_results")
    if isinstance(unit_out, Mapping) and unit_out.get("terminal_status") == ProducerStatus.SKIPPED_POLICY.value:
        return
    receipt_path = context.output_dir(RESULTS_REPOSITORY_PUSH_RECEIPT) / RECEIPT_FILENAME
    if not receipt_path.is_file():
        raise ValueError("results_repository_push completed without results-repository-push.json")
    doc = json.loads(receipt_path.read_text(encoding="utf-8"))
    if doc.get("schema") != SCHEMA:
        raise ValueError("invalid results-repository-push.json schema")
    validate_allowed_repository(doc.get("repository"), enabled=True)


def _finalize_result(_context: JobContext, raw: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(raw)
    outputs = result.get("outputs") if isinstance(result.get("outputs"), Mapping) else {}
    unit_out = outputs.get("publish.push_results") if isinstance(outputs, Mapping) else None
    if isinstance(unit_out, Mapping):
        unit_term = unit_out.get("terminal_status")
        if unit_term == ProducerStatus.SKIPPED_POLICY.value:
            return {
                **result,
                "schema": SCHEMA,
                "status": ProducerStatus.NOT_APPLICABLE.value,
                "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
                "disposition": ProducerStatus.SKIPPED_POLICY.value,
            }
        if isinstance(unit_out.get("artifact"), Mapping):
            result["artifact"] = dict(unit_out["artifact"])
    terminal = str(result.get("status") or ProducerStatus.SUCCEEDED.value)
    return {
        **result,
        "schema": SCHEMA,
        "status": terminal,
        "terminal_status": terminal,
    }


def build_job(
    *,
    git_runner: GitRunner | None = None,
    http_requester: HttpRequester | None = None,
) -> Job:
    requester = http_requester if http_requester is not None else _default_http_requester

    def push_results(unit: UnitContext) -> Mapping[str, Any]:
        settings = ResultsRepositoryPushSettings.from_mapping(unit.job.config.settings)
        if not settings.enabled:
            return {
                "schema": SCHEMA,
                "enabled": False,
                "gaps": [],
                "terminal_status": ProducerStatus.SKIPPED_POLICY.value,
                "coverage_disposition": CoverageDisposition.SKIPPED_POLICY.value,
            }

        repository = validate_allowed_repository(settings.repository, enabled=True)
        if (
            ALLOWED_REPOSITORY_RE.fullmatch(repository) is None
            or not repository.startswith(f"{ALLOWED_REPOSITORY_OWNER}/")
            or repository.endswith(".git")
            or ".." in repository
        ):
            raise ValueError("results_repository_push refuses destinations outside william-sollers_xbox/")
        remote_url = f"https://github.com/{repository}.git"

        run_id = _validate_safe_segment(unit.job.run_id, "run_id")
        product_slug = _resolve_product_slug(Path(unit.job.run_root))
        prefix = settings.destination_prefix.strip("/")
        archive_subpath = (
            f"{prefix}/{product_slug}/{run_id}"
            if product_slug
            else f"{prefix}/{run_id}"
        )

        staged_payloads, exported_files, omitted_oversize, gap_messages, total_bytes = _collect_verified_files(
            unit.job,
            settings,
            archive_subpath,
        )
        for gap_msg in gap_messages:
            unit.job.record_gap(gap_msg, unit_id=unit.unit_id)

        raw_token = os.environ.get(settings.token_env, "")
        token = raw_token.strip()
        secrets_to_redact: list[str] = []
        auth_args: list[str] = []
        if token:
            if "\x00" in token or "\r" in token or "\n" in token:
                raise ValueError(f"{settings.token_env} contains invalid control characters")
            basic_b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
            auth_header = f"AUTHORIZATION: basic {basic_b64}"
            auth_args = ["-c", f"http.https://github.com/.extraheader={auth_header}"]
            secrets_to_redact.extend([auth_header, basic_b64, token])

        export_manifest = {
            "schema": EXPORT_MANIFEST_SCHEMA,
            "run_id": run_id,
            "product": product_slug,
            "repository": repository,
            "branch": settings.branch,
            "archive_subpath": archive_subpath,
            "file_count": len(exported_files),
            "total_bytes": total_bytes,
            "files": exported_files,
            **({"omitted_oversize_files": omitted_oversize} if omitted_oversize else {}),
        }
        manifest_bytes = canonical_json(export_manifest)

        if git_runner is None:
            commit_sha = _publish_via_github_api(
                repository=repository,
                branch=settings.branch,
                archive_subpath=archive_subpath,
                staged_payloads=staged_payloads,
                manifest_bytes=manifest_bytes,
                token=token,
                timeout_seconds=settings.timeout_seconds,
                requester=requester,
                secrets_to_redact=secrets_to_redact,
            )
        else:
            git_env = {k: v for k, v in os.environ.items() if k != settings.token_env}
            git_env["GIT_TERMINAL_PROMPT"] = "0"

            def invoke_git(
                argv: Sequence[str], *, cwd: Path, subcommand: str, allow_fail: bool = False
            ) -> subprocess.CompletedProcess[str]:
                proc = git_runner(
                    list(argv),
                    cwd=cwd,
                    env=git_env,
                    timeout=settings.timeout_seconds,
                )
                if proc.returncode != 0 and not allow_fail:
                    detail = _redact_secrets(
                        (proc.stderr or proc.stdout or "").strip(),
                        secrets_to_redact,
                    )[:512]
                    suffix = f": {detail}" if detail else ""
                    raise RuntimeError(
                        f"results_repository_push git {subcommand} failed with exit code {proc.returncode}{suffix}"
                    )
                return proc

            unit.unit_root.mkdir(parents=True, exist_ok=True)
            scratch_dir = Path(tempfile.mkdtemp(prefix=".git-push-", dir=unit.unit_root))
            os.chmod(scratch_dir, 0o700)
            try:
                clone_dir = scratch_dir / "repo"
                clone_proc = invoke_git(
                    [
                        "git",
                        *auth_args,
                        "clone",
                        "--depth",
                        "1",
                        "--branch",
                        settings.branch,
                        remote_url,
                        str(clone_dir),
                    ],
                    cwd=scratch_dir,
                    subcommand="clone",
                    allow_fail=True,
                )
                if clone_proc.returncode != 0:
                    if not _is_empty_remote_clone_failure(clone_proc):
                        detail = _redact_secrets(
                            (clone_proc.stderr or clone_proc.stdout or "").strip(),
                            secrets_to_redact,
                        )[:512]
                        suffix = f": {detail}" if detail else ""
                        raise RuntimeError(
                            f"results_repository_push git clone failed with exit code {clone_proc.returncode}{suffix}"
                        )
                    _cleanup_temp_tree(clone_dir)
                    clone_dir.mkdir(parents=True, exist_ok=True)
                    invoke_git(["git", "init"], cwd=clone_dir, subcommand="init")
                    invoke_git(
                        ["git", "checkout", "-b", settings.branch],
                        cwd=clone_dir,
                        subcommand="checkout",
                    )
                    invoke_git(
                        ["git", "remote", "add", "origin", remote_url],
                        cwd=clone_dir,
                        subcommand="remote-add",
                    )
                else:
                    clone_dir.mkdir(parents=True, exist_ok=True)

                archive_root = clone_dir.joinpath(*archive_subpath.split("/"))
                archive_root.mkdir(parents=True, exist_ok=True)

                for rel_posix, payload_bytes in staged_payloads:
                    dst_path = archive_root.joinpath(*rel_posix.split("/"))
                    dst_path.parent.mkdir(parents=True, exist_ok=True)
                    atomic_bytes(dst_path, payload_bytes)
                atomic_bytes(archive_root / EXPORT_MANIFEST_FILENAME, manifest_bytes)

                git_config_file = clone_dir / ".git" / "config"
                if git_config_file.is_file() and secrets_to_redact:
                    cfg_text = git_config_file.read_text(encoding="utf-8", errors="replace")
                    if any(secret and secret in cfg_text for secret in secrets_to_redact):
                        raise RuntimeError("refusing push: credential leaked into .git/config")

                invoke_git(["git", "config", "user.name", "appsec-review"], cwd=clone_dir, subcommand="config-user-name")
                invoke_git(
                    ["git", "config", "user.email", "appsec-review@users.noreply.github.com"],
                    cwd=clone_dir,
                    subcommand="config-user-email",
                )
                invoke_git(["git", "add", "--", archive_subpath], cwd=clone_dir, subcommand="add")
                status_proc = invoke_git(["git", "status", "--porcelain"], cwd=clone_dir, subcommand="status")
                if (status_proc.stdout or "").strip():
                    invoke_git(
                        ["git", "commit", "-m", f"Publish review results for {archive_subpath}"],
                        cwd=clone_dir,
                        subcommand="commit",
                    )
                rev_proc = invoke_git(["git", "rev-parse", "HEAD"], cwd=clone_dir, subcommand="rev-parse")
                commit_sha = (rev_proc.stdout or "").strip().lower()
                if _COMMIT_SHA_RE.fullmatch(commit_sha) is None:
                    raise RuntimeError("results_repository_push git rev-parse HEAD returned an invalid commit SHA")

                invoke_git(
                    ["git", *auth_args, "push", "origin", f"HEAD:refs/heads/{settings.branch}"],
                    cwd=clone_dir,
                    subcommand="push",
                )
            finally:
                _cleanup_temp_tree(scratch_dir)

        receipt = {
            "schema": SCHEMA,
            "run_id": run_id,
            "product": product_slug,
            "repository": repository,
            "branch": settings.branch,
            "archive_subpath": archive_subpath,
            "commit_sha": commit_sha,
            "file_count": len(exported_files),
            "total_bytes": total_bytes,
            "files": exported_files,
            **({"omitted_oversize_files": omitted_oversize} if omitted_oversize else {}),
            **({"gaps": gap_messages} if gap_messages else {}),
        }
        receipt_path = unit.job.write_json(RESULTS_REPOSITORY_PUSH_RECEIPT, RECEIPT_FILENAME, receipt)
        receipt_sha256 = file_sha256(receipt_path)
        os.chmod(receipt_path, 0o444)

        unit.job.events.write(
            "RESULTS_REPOSITORY_PUSHED",
            repository=repository,
            branch=settings.branch,
            archive_subpath=archive_subpath,
            commit_sha=commit_sha,
            file_count=len(exported_files),
            total_bytes=total_bytes,
        )
        rel_receipt = receipt_path.resolve().relative_to(Path(unit.job.run_root).resolve()).as_posix()
        term_status = (
            ProducerStatus.COMPLETED_WITH_GAPS.value
            if gap_messages
            else ProducerStatus.SUCCEEDED.value
        )
        return {
            "schema": SCHEMA,
            "artifact": {
                "path": rel_receipt,
                "sha256": receipt_sha256,
            },
            "repository": repository,
            "branch": settings.branch,
            "archive_subpath": archive_subpath,
            "commit_sha": commit_sha,
            "item_count": len(exported_files),
            "file_count": len(exported_files),
            "total_bytes": total_bytes,
            "gaps": gap_messages,
            "terminal_status": term_status,
        }

    units = (Unit("publish.push_results", push_results),)
    return Job(
        job_id=JOB_ID,
        name="results_repository_push",
        handler=UnitExecutor(units, workers=1).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.NONE,
        input_validators=(_validate_config,),
        output_validators=(_validate_output,),
        schema_identity=SCHEMA,
        units=units,
        result_transform=_finalize_result,
        stop_on_fault=True,
    )
