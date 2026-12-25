"""``job_results_repository_push``: terminal export of sealed run artifacts to ``william-sollers_xbox/``."""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping, Sequence
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any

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
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256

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


def _redact_secrets(text: str, secrets: Sequence[str]) -> str:
    sanitized = text
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def _validate_safe_segment(value: str, label: str) -> str:
    if not isinstance(value, str) or _SAFE_SEGMENT_RE.fullmatch(value) is None or ".." in value:
        raise ValueError(f"invalid {label} path segment: {value!r}")
    return value


def _ensure_no_symlinks_along(base_root: Path, relative_posix: str) -> Path:
    current = base_root
    for part in relative_posix.split("/"):
        current = current / part
        if current.is_symlink():
            raise ValueError(f"symlinked file refused in results_repository_push: {relative_posix}")
    return current


def _read_optional_run_json(run_root: Path, relative_posix: str) -> Mapping[str, Any]:
    candidate = _ensure_no_symlinks_along(run_root, relative_posix)
    if not candidate.exists():
        return {}
    run_real = run_root.resolve()
    resolved = candidate.resolve()
    if run_real not in resolved.parents or not stat.S_ISREG(candidate.lstat().st_mode):
        raise ValueError(f"invalid configuration path in results_repository_push: {relative_posix}")
    payload = json.loads(resolved.read_text(encoding="utf-8"))
    return payload if isinstance(payload, Mapping) else {}


def _resolve_product_slug(run_root: Path) -> str | None:
    resolved = _read_optional_run_json(run_root, "data/configuration/resolved.json")
    manifest = _read_optional_run_json(run_root, "data/configuration/manifest.json")
    candidates: list[Any] = [
        resolved.get("product"),
        (manifest.get("selection") or {}).get("product")
        if isinstance(manifest.get("selection"), Mapping)
        else None,
        (resolved.get("selection") or {}).get("product")
        if isinstance(resolved.get("selection"), Mapping)
        else None,
    ]
    for raw in candidates:
        if isinstance(raw, Mapping):
            raw = raw.get("slug") or raw.get("id") or raw.get("name")
        if isinstance(raw, str) and raw.strip():
            return _validate_safe_segment(raw.strip(), "product_slug")
    return None


def _assert_no_symlinks_in_tree(tree_root: Path, run_real: Path) -> None:
    if tree_root.is_symlink():
        raise ValueError(f"symlinked output root refused in results_repository_push: {tree_root.name}")
    if not tree_root.exists():
        return
    for dirpath_str, dirnames, filenames in os.walk(tree_root, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        if dirpath.is_symlink():
            raise ValueError("symlinked directory refused in results_repository_push")
        resolved_dir = dirpath.resolve()
        if resolved_dir != run_real and run_real not in resolved_dir.parents:
            raise ValueError("published output directory escapes run root")
        for dname in dirnames:
            if (dirpath / dname).is_symlink():
                raise ValueError(f"symlinked directory refused in results_repository_push: {dname}")
        for fname in filenames:
            fpath = dirpath / fname
            if fpath.is_symlink():
                raise ValueError(f"symlinked artifact refused in results_repository_push: {fname}")
            st = fpath.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"non-regular file refused in results_repository_push: {fname}")
            if run_real not in fpath.resolve().parents:
                raise ValueError("published artifact escapes run root")


def _collect_verified_files(
    job_ctx: JobContext,
    settings: ResultsRepositoryPushSettings,
    archive_subpath: str,
) -> tuple[list[tuple[str, Path]], list[dict[str, Any]], int]:
    run_root = Path(job_ctx.run_root)
    run_real = run_root.resolve()

    # Exercise typed JobContext consumer contracts for required & optional upstream artifacts.
    job_ctx.require_inputs(PUBLICATION_GATE_DECISIONS)
    job_ctx.require_inputs(FINAL_REPORT_PUBLICATIONS)
    job_ctx.inputs(FINAL_REPORT_SARIF)
    job_ctx.inputs(FINAL_REPORT_SARIF_ACCOUNTING)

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
    staged_pairs: list[tuple[str, Path]] = []
    total_bytes = 0

    for rel_posix, src_path in ordered_items:
        st = src_path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"symlink or non-regular file refused: {rel_posix}")
        size_bytes = int(st.st_size)
        if total_bytes + size_bytes > settings.max_total_bytes:
            raise ValueError(
                f"results_repository_push staged bytes ({total_bytes + size_bytes}) "
                f"exceed max_total_bytes ({settings.max_total_bytes})"
            )
        digest = file_sha256(src_path)
        total_bytes += size_bytes
        staged_pairs.append((rel_posix, src_path))
        exported_files.append({
            "path": rel_posix,
            "archive_path": f"{archive_subpath}/{rel_posix}",
            "size_bytes": size_bytes,
            "sha256": digest,
        })

    return staged_pairs, exported_files, total_bytes


def _is_empty_remote_clone_failure(proc: subprocess.CompletedProcess[str]) -> bool:
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
    if any(marker in combined for marker in _HARD_CLONE_ERROR_PATTERNS):
        return False
    if any(marker in combined for marker in _EMPTY_CLONE_PATTERNS):
        return True
    return False


def _copy_file_verified(src: Path, dst: Path, *, expected_size: int, expected_sha256: str) -> None:
    if src.is_symlink():
        raise ValueError(f"symlinked source refused during staging: {src.name}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    data = src.read_bytes()
    if len(data) != expected_size or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError(f"staged file changed during export: {src.name}")
    atomic_bytes(dst, data)


def _cleanup_temp_tree(path: Path) -> None:
    if not path.exists():
        return
    unseal_tree(path)
    shutil.rmtree(path, ignore_errors=True)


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


def build_job(*, git_runner: GitRunner | None = None) -> Job:
    runner = git_runner if git_runner is not None else _default_git_runner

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

        staged_pairs, exported_files, total_bytes = _collect_verified_files(
            unit.job,
            settings,
            archive_subpath,
        )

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

        git_env = {k: v for k, v in os.environ.items() if k != settings.token_env}
        git_env["GIT_TERMINAL_PROMPT"] = "0"

        def invoke_git(argv: Sequence[str], *, cwd: Path, subcommand: str, allow_fail: bool = False) -> subprocess.CompletedProcess[str]:
            proc = runner(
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

            by_rel_meta = {entry["path"]: entry for entry in exported_files}
            for rel_posix, src_path in staged_pairs:
                meta = by_rel_meta[rel_posix]
                dst_path = archive_root.joinpath(*rel_posix.split("/"))
                _copy_file_verified(
                    src_path,
                    dst_path,
                    expected_size=meta["size_bytes"],
                    expected_sha256=meta["sha256"],
                )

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
            }
            atomic_json(archive_root / EXPORT_MANIFEST_FILENAME, export_manifest)

            git_config_file = clone_dir / ".git" / "config"
            if git_config_file.is_file() and secrets_to_redact:
                cfg_text = git_config_file.read_text(encoding="utf-8", errors="replace")
                if any(secret and secret in cfg_text for secret in secrets_to_redact):
                    raise RuntimeError("refusing push: credential leaked into .git/config")

            invoke_git(
                ["git", "config", "user.name", "appsec-review"],
                cwd=clone_dir,
                subcommand="config-user-name",
            )
            invoke_git(
                ["git", "config", "user.email", "appsec-review@users.noreply.github.com"],
                cwd=clone_dir,
                subcommand="config-user-email",
            )
            invoke_git(
                ["git", "add", "--", archive_subpath],
                cwd=clone_dir,
                subcommand="add",
            )
            status_proc = invoke_git(
                ["git", "status", "--porcelain"],
                cwd=clone_dir,
                subcommand="status",
            )
            if (status_proc.stdout or "").strip():
                invoke_git(
                    ["git", "commit", "-m", f"Publish review results for {archive_subpath}"],
                    cwd=clone_dir,
                    subcommand="commit",
                )
            rev_proc = invoke_git(
                ["git", "rev-parse", "HEAD"],
                cwd=clone_dir,
                subcommand="rev-parse",
            )
            commit_sha = (rev_proc.stdout or "").strip().lower()
            if _COMMIT_SHA_RE.fullmatch(commit_sha) is None:
                raise RuntimeError("results_repository_push git rev-parse HEAD returned an invalid commit SHA")

            invoke_git(
                [
                    "git",
                    *auth_args,
                    "push",
                    "origin",
                    f"HEAD:refs/heads/{settings.branch}",
                ],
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
            "gaps": [],
            "terminal_status": ProducerStatus.SUCCEEDED.value,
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
    )
