from __future__ import annotations

import argparse
from collections.abc import Iterable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import time
from types import MappingProxyType
from typing import Any

from appsec_review.binary_decompilation.prestage import prestage_binaries_for_target
from appsec_review.config import AppConfig, PROFILES, load_config
from appsec_review.observability.funnel import compute_run_funnel
from appsec_review.orchestration.topology import wave1_dependencies
from appsec_review.reporting.github_export import export_github_bundle
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.runner import JobRunner
from appsec_review.runtime import GraphRunner, active_job_ids, job_is_enabled
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.lean.statement_check_cli import add_parser as add_lean_parser, run as run_lean
from appsec_review.signing.cli import (
    add_parser as add_signing_parser, load_signing_config, run as run_signing,
)

INDEX_TERMINAL_JOB_ID = "job_review_data_indexing"
VETTING_JOB_ID = "job_inference_security_review"
QUICK_REVIEW_DEFAULT_PROFILE = "copilot-fast-triage"
_DIFF_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff_changed_lines(diff_text: str) -> dict[str, set[int]]:
    """Parse unified-diff hunks into 1-based new-file (``+``) line sets keyed by repo-relative path."""
    changed: dict[str, set[int]] = {}
    lines = re.split(r"\r?\n", diff_text)
    current_file: str | None = None
    prev_minus_header: str | None = None
    in_hunk = False
    new_line = 0
    old_remaining = 0
    new_remaining = 0

    def _clean_header_path(raw: str) -> str:
        trimmed = raw.split("\t", 1)[0].strip()
        if len(trimmed) >= 2 and trimmed[0] == '"' and trimmed[-1] == '"':
            trimmed = trimmed[1:-1]
        return trimmed.replace("\\", "/")

    def _normalize_diff_target(raw_plus: str, minus_hdr: str | None) -> str | None:
        cleaned = _clean_header_path(raw_plus)
        if not cleaned or cleaned == "/dev/null":
            return None
        strip_git_b = cleaned.startswith("b/") and (
            minus_hdr is None
            or minus_hdr == "/dev/null"
            or minus_hdr.startswith("a/")
        )
        candidate = cleaned[2:] if strip_git_b else cleaned
        while candidate.startswith("./"):
            candidate = candidate[2:]
        candidate = candidate.lstrip("/")
        if (
            not candidate
            or ":" in candidate
            or any(part in {"", ".", ".."} for part in candidate.split("/"))
        ):
            return None
        return candidate

    total = len(lines)
    idx = 0
    while idx < total:
        line = lines[idx]
        if line.startswith(("diff --git ", "diff -u ", "diff -r ")):
            in_hunk = False
            current_file = None
            prev_minus_header = None
            idx += 1
            continue

        hunk_match = _DIFF_HUNK_RE.match(line)
        if hunk_match is not None:
            old_remaining = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
            new_line = int(hunk_match.group(3))
            new_remaining = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
            in_hunk = current_file is not None and (old_remaining > 0 or new_remaining > 0)
            if current_file is not None:
                changed.setdefault(current_file, set())
            idx += 1
            continue

        is_file_header_pair = (
            line.startswith("--- ")
            and idx + 1 < total
            and lines[idx + 1].startswith("+++ ")
        )
        if not in_hunk or is_file_header_pair:
            if line.startswith("--- "):
                prev_minus_header = _clean_header_path(line[4:])
                in_hunk = False
                idx += 1
                continue
            if line.startswith("+++ "):
                current_file = _normalize_diff_target(line[4:], prev_minus_header)
                if current_file is not None:
                    changed.setdefault(current_file, set())
                in_hunk = False
                idx += 1
                continue
            idx += 1
            continue

        if line.startswith("+"):
            if current_file is not None and new_line >= 1:
                changed.setdefault(current_file, set()).add(new_line)
            new_line += 1
            if new_remaining > 0:
                new_remaining -= 1
        elif line.startswith("-"):
            if old_remaining > 0:
                old_remaining -= 1
        elif line.startswith(" "):
            new_line += 1
            if old_remaining > 0:
                old_remaining -= 1
            if new_remaining > 0:
                new_remaining -= 1
        elif line.startswith("\\"):
            pass
        else:
            in_hunk = False
            continue

        if old_remaining == 0 and new_remaining == 0:
            in_hunk = False
        idx += 1

    return changed


@contextmanager
def _local_zero_signing_ceremony(enforce_signing: bool):
    """Disable process-wide image-signature verification unless ``--enforce-signing`` is requested."""
    if enforce_signing:
        yield
        return
    from appsec_review.signing import policy as signing_policy
    from appsec_review.signing.images import DisabledImageVerifier

    with signing_policy._lock:
        prev_override = signing_policy._override
        prev_default = signing_policy._default
    signing_policy.set_default_image_verifier(DisabledImageVerifier())
    try:
        yield
    finally:
        with signing_policy._lock:
            signing_policy._override = prev_override
            signing_policy._default = prev_default


def _apply_local_quick_review_overrides(
    config: AppConfig,
    *,
    disable_signing: bool,
    disable_jobs: Iterable[str] = (),
) -> AppConfig:
    """Apply in-memory zero-ceremony local overrides while keeping ``resolved_json`` consistent."""
    from appsec_review.config.image_pin_verification import ImagePinVerificationSettings
    from appsec_review.config.signing import IMAGE_ENFORCEMENT_DISABLED

    jobs_to_disable = [
        job_id
        for job_id in dict.fromkeys(disable_jobs)
        if job_id in config.jobs and job_is_enabled(config, job_id)
    ]
    need_signing_override = disable_signing and config.signing.image_enforced
    if not need_signing_override and not jobs_to_disable:
        return config

    resolved_doc = json.loads(config.resolved_json.decode("utf-8"))
    new_signing = config.signing
    if need_signing_override:
        new_signing = replace(config.signing, image_enforcement=IMAGE_ENFORCEMENT_DISABLED)
        resolved_doc["signing"] = new_signing.view()

    updated_jobs = dict(config.jobs)
    for job_id in jobs_to_disable:
        job_cfg = updated_jobs[job_id]
        new_settings = {**dict(job_cfg.settings), "enabled": False}
        new_typed = (
            ImagePinVerificationSettings(enabled=False)
            if job_id == "job_image_pin_verification"
            else job_cfg.typed_settings
        )
        updated_jobs[job_id] = replace(
            job_cfg,
            settings=MappingProxyType(new_settings),
            typed_settings=new_typed,
        )
        if isinstance(resolved_doc.get("jobs"), dict) and isinstance(resolved_doc["jobs"].get(job_id), dict):
            resolved_doc["jobs"][job_id].setdefault("settings", {})["enabled"] = False

    resolved_json = (
        json.dumps(resolved_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    return replace(
        config,
        signing=new_signing,
        jobs=MappingProxyType(updated_jobs),
        resolved_json=resolved_json,
        resolved_sha256=hashlib.sha256(resolved_json).hexdigest(),
    )


def _iter_published_artifact_files(run_root: Path, artifact: Any) -> list[tuple[str, Path]]:
    from appsec_review.runtime.artifacts import (
        current_link_path,
        resolve_artifact_inputs,
        resolve_current_attempt,
    )

    opt_artifact = replace(artifact, optional=True)
    resolved = resolve_artifact_inputs(run_root, opt_artifact)
    if resolved:
        return [(item.relative_path, item.path.resolve()) for item in resolved if item.path.is_file()]
    if resolve_current_attempt(run_root, opt_artifact.job, "default") is None:
        return []
    out_dir = current_link_path(run_root, opt_artifact.job, "default") / "out" / opt_artifact.name
    if not out_dir.is_dir():
        return []
    matches: list[tuple[str, Path]] = []
    for candidate in out_dir.glob(opt_artifact.pattern):
        if candidate.is_file():
            rel = candidate.relative_to(out_dir).as_posix()
            matches.append((rel, candidate.resolve()))
    matches.sort(key=lambda pair: pair[0])
    return matches


def _resolve_quick_review_outputs(run_root: Path) -> dict[str, str | None]:
    from appsec_review.jobs.artifacts import FINAL_REPORT_PUBLICATIONS, FINAL_REPORT_SARIF
    from appsec_review.reporting.sarif_contracts import SARIF_DOCUMENT_NAME

    outputs: dict[str, str | None] = {
        "final_report_html": None,
        "final_report_markdown": None,
        "final_report_json": None,
        "findings_sarif": None,
    }
    for rel, path in _iter_published_artifact_files(run_root, FINAL_REPORT_PUBLICATIONS):
        if rel == "final-report.html" or rel.endswith("/final-report.html"):
            outputs["final_report_html"] = str(path)
        elif rel == "final-report.md" or rel.endswith("/final-report.md"):
            outputs["final_report_markdown"] = str(path)
        elif rel == "final-report.json" or rel.endswith("/final-report.json"):
            outputs["final_report_json"] = str(path)

    sarif_files = _iter_published_artifact_files(run_root, FINAL_REPORT_SARIF)
    for rel, path in sarif_files:
        if rel == SARIF_DOCUMENT_NAME or rel.endswith(f"/{SARIF_DOCUMENT_NAME}"):
            outputs["findings_sarif"] = str(path)
            break
    if outputs["findings_sarif"] is None and sarif_files:
        outputs["findings_sarif"] = str(sarif_files[0][1])
    return outputs


def _inspect_configured_binary_publications(config: AppConfig) -> dict[str, Any] | None:
    """Verify configured binary publications without running Ghidra when ``--decompile-binaries`` is off."""
    settings = config.binary_decompilation
    if not settings.binaries:
        return None
    from appsec_review.binary_decompilation import PublicationError, resolve_current

    verified: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []
    request_fields = ("processor", "compiler_spec", "loader", "debug_symbols_sha256")
    for request in settings.binaries:
        expected = {
            "processor": request.processor,
            "compiler_spec": request.compiler_spec,
            "loader": request.loader,
            "debug_symbols_sha256": request.debug_symbols_sha256,
        }
        try:
            summary = resolve_current(config.runtime.data_dir, request.sha256)
            manifest = json.loads((Path(summary["path"]) / "manifest.json").read_text(encoding="utf-8"))
            recorded = manifest.get("request", {})
            mismatched = [name for name in request_fields if recorded.get(name) != expected[name]]
            if mismatched:
                raise PublicationError("current publication was made for another request: " + ", ".join(mismatched))
            verified.append({
                "binary_id": request.binary_id,
                "binary_sha256": request.sha256,
                "identity": summary["identity"],
                "manifest_sha256": summary["manifest_sha256"],
                "path": summary["path"],
            })
        except (OSError, ValueError) as exc:
            unverified.append({
                "binary_id": request.binary_id,
                "binary_sha256": request.sha256,
                "required": request.required,
                "reason": str(exc)[:500],
            })
    return {
        "verified": verified,
        "unverified": unverified,
        "hint": (
            "Pass --decompile-binaries (or run `appsec-review binary-decompile`) to pre-stage Ghidra publications."
            if unverified
            else None
        ),
    }


def _graph_order() -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The resumable graph and its post-index consumers, in the order Dagster's ``wave1_review`` uses."""
    order = tuple(wave1_dependencies(frozenset(builtin_registry().job_ids())) or ())
    split = order.index(INDEX_TERMINAL_JOB_ID) + 1
    return order[:split], order[split:]


# The deterministic review graph in execution order; ``start``, ``resume`` and ``--force-from`` all
# use it. It is derived from ``orchestration.topology`` so the CLI and Dagster run the same jobs.
# ``job_image_pin_verification`` runs after the model gate and before intake and fails the run
# when any enabled catalog image or configured image-ID pin does not resolve on the local daemon to
# exactly its pinned image; it never builds an image. ``job_target_acquisition`` then acquires (or
# re-verifies) every component of the system named by ``--system`` into ``targets/<system>/`` before
# intake fingerprints that composed root; without ``--system`` it is a recorded no-op. ``job_code_graph_index``
# consumes CodeQL and prioritization output and must precede the indexing job that accounts for it.
# The code graph and security tags contextualize OWASP before data indexing, hunt assembly and
# red/blue investigation. Consumers of the accepted index (``POST_INDEX_JOB_IDS``) run after the resumable graph.
GRAPH_JOB_IDS, POST_INDEX_JOB_IDS = _graph_order()
# Jobs that are outside the automatic graph while ``settings.enabled`` is false and that an operator may still
# dispatch directly on a finished run (`run <job> --run-id <id> --upstream-from-run`). Every other disabled job
# is refused: disabling it means "do not run it".
MANUAL_JOB_IDS = frozenset({"job_poc_generation"})


def _enabled_dependencies(selected: Iterable[str]) -> Mapping[str, tuple[str, ...]]:
    """The dependencies Dagster uses: a disabled job's own producers take its place."""
    dependencies = wave1_dependencies(frozenset(selected))
    if dependencies is None:
        raise ValueError("the enabled jobs do not form a complete review graph")
    return dependencies


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="appsec-review")
    root.add_argument("--config", default="appsec-review.toml",
                      help="optional local path or file URI (defaults to repository configuration)")
    root.add_argument("--profile", choices=PROFILES, default=None,
                      help="runtime profile (overrides APPSEC_REVIEW_PROFILE and the host default for new runs)")
    commands = root.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="dispatch one job")
    run.add_argument("job_id")
    run.add_argument("--run-id")
    run.add_argument("--trigger", choices=("manual", "schedule"), default="manual")
    run.add_argument("--target", type=Path,
                     help="target checkout for target-reading jobs (default: APPSEC_REVIEW_TARGET)")
    run.add_argument("--iteration-request",
                     help="immutable run-owned request reference JSON for job_build_iteration only")
    run.add_argument("--upstream-from-run", action="store_true",
                     help="refuse to start unless every enabled job whose artifacts this job reads has completed "
                          "in the run")
    run.add_argument("--admit-manual-poc", action="store_true",
                     help="explicitly bind a manually run, disabled PoC job when rerunning the final gate")
    run.add_argument("--no-build", action="store_true",
                     help="run a source-only review without executing target builds (sets build_capture.mode=disabled)")

    def add_checker_choices(command: argparse.ArgumentParser) -> None:
        for name in ("cbmc", "esbmc"):
            group = command.add_mutually_exclusive_group()
            group.add_argument(f"--{name}", dest=name, action="store_true", default=None,
                               help=f"enable job_{name}_analysis bounded model checking for this run")
            group.add_argument(f"--no-{name}", dest=name, action="store_false", default=None,
                               help=f"disable job_{name}_analysis bounded model checking for this run")

    add_checker_choices(run)

    def target_choice(command: argparse.ArgumentParser) -> None:
        choice = command.add_mutually_exclusive_group(required=True)
        choice.add_argument("--target", type=Path, help="an existing target checkout to review")
        choice.add_argument("--system", metavar="ID",
                            help="a configured [[target_acquisition.systems]] id: job_target_acquisition "
                                 "acquires (or re-verifies) its components into targets/<id>/ in parallel, "
                                 "then the graph reviews that composed root")

    start = commands.add_parser("start", help="start the deterministic review graph")
    target_choice(start)
    start.add_argument("--collection-only", action="store_true",
                       help="stop at the accepted catalog without performing the downstream review")
    start.add_argument("--compiler-target", choices=("clang", "msvc"), default="clang",
                       help="native debug-symbol compiler family for this run (default: clang)")
    start.add_argument("--no-build", action="store_true",
                       help="run a source-only review without executing target builds (sets build_capture.mode=disabled)")
    add_checker_choices(start)

    quick = commands.add_parser(
        "quick-review",
        help="run a zero-ceremony local security review on a directory without Dagster or Postgres",
    )
    quick.add_argument("target", type=Path, help="local repository or directory path to review")
    quick.add_argument(
        "--profile",
        dest="quick_profile",
        choices=PROFILES,
        default=None,
        help=f"runtime profile (defaults to {QUICK_REVIEW_DEFAULT_PROFILE} when unset)",
    )
    quick.add_argument(
        "--max-workers",
        type=int,
        default=4,
        help="maximum parallel DAG workers (default: 4)",
    )
    quick.add_argument(
        "--run-id",
        default=None,
        help="resume an interrupted local quick-review run in-place",
    )
    quick.add_argument(
        "--compiler-target",
        choices=("clang", "msvc"),
        default="clang",
        help="native debug-symbol compiler family for this run (default: clang)",
    )
    quick.add_argument(
        "--skip-preflight-gates",
        action="store_true",
        help="skip local image-pin and target-acquisition preflight gates",
    )
    quick.add_argument(
        "--skip-image-pin-check",
        action="store_true",
        help="skip job_image_pin_verification when catalog digests are not locally pinned",
    )
    quick.add_argument(
        "--enforce-signing",
        action="store_true",
        help="enforce configured [signing] image signature verification",
    )
    quick.add_argument(
        "--decompile-binaries",
        action="store_true",
        help="auto-discover and pre-stage native binaries via Ghidra before review",
    )
    quick.add_argument(
        "--force-decompile",
        action="store_true",
        help="re-run Ghidra decompilation even when verified publications exist",
    )
    quick.add_argument(
        "--no-build",
        action="store_true",
        help="run a source-only review without executing target builds (sets build_capture.mode=disabled)",
    )
    add_checker_choices(quick)

    export_gh = commands.add_parser(
        "export-github",
        help="export PR review comments, GitHub Issues, and Code Scanning SARIF upload payloads",
    )
    export_gh.add_argument("--run-id", required=True, help="application run ID to export")
    export_gh.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="destination directory (defaults to runs/<run_id>/exports/github)",
    )
    export_gh.add_argument("--repo", default=None, help="GitHub repository in owner/repo format")
    export_gh.add_argument(
        "--pr",
        "--pr-number",
        dest="pr_number",
        type=int,
        default=None,
        help="GitHub pull request number",
    )
    export_gh.add_argument("--commit-sha", default=None, help="Git commit SHA for PR review / SARIF upload")
    export_gh.add_argument(
        "--ref",
        default=None,
        help="Git ref for SARIF upload (e.g. refs/heads/main or refs/pull/N/head)",
    )
    export_gh.add_argument(
        "--diff-file",
        type=Path,
        default=None,
        help="unified diff file used to filter inline PR comments to changed (+) diff lines",
    )

    plan = commands.add_parser("plan-resume", help="explain review resume decisions")
    plan.add_argument("--run-id", required=True)
    target_choice(plan)
    plan.add_argument("--restart-from-job", "--force-from", dest="restart_from_job",
                      choices=(*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS),
                      help="unlink current symlinks at this job and its transitive DAG descendants, then run forward")

    resume = commands.add_parser("resume", help="resume the deterministic review graph")
    resume.add_argument("--run-id", required=True)
    target_choice(resume)
    resume.add_argument("--restart-from-job", "--force-from", dest="restart_from_job",
                        choices=(*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS),
                        help="unlink current symlinks at this job and its transitive DAG descendants, then run forward")

    repair = commands.add_parser("plan-repair", help="inspect topological recovery and restart plan")
    repair.add_argument("--run-id", required=True)
    repair.add_argument("--target", type=Path, required=True)
    repair.add_argument("--restart-from-job", "--force-from", dest="restart_from_job",
                        choices=(*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS))
    selection = commands.add_parser("select-job-tests", help="print explicit test selectors without executing tests")
    selection.add_argument("--job", action="append", required=True)
    selection.add_argument("--kind", choices=("unit", "integration", "acceptance", "live"), default="unit")

    tools = commands.add_parser("plan-tools", help="list planned static-tool applicability")
    tools.add_argument("--run-id", required=True)

    development = commands.add_parser(
        "check-dev-input",
        help="call a consumer's lookup on a job's development input override; no attempt, Dagster or publication")
    development.add_argument("--run-id", required=True)
    development.add_argument("--job", required=True, help="the consuming job whose override is checked")
    development.add_argument("--lookup", required=True,
                             help="appsec_review.<module>:<function>, called as function(run_root, *--args)")
    development.add_argument("--args", default="[]", help="JSON array of further positional arguments")
    development.add_argument("--original", action="store_true",
                             help="resolve ordinary inputs instead of the override (the before case)")
    development.add_argument("--max-chars", type=int, default=20000, help="truncate the printed result")

    context = commands.add_parser("build-failure-context", help="pin actual failure inputs and explicit product declarations")
    context.add_argument("--run-id", required=True)
    context.add_argument("--node-id", required=True)
    context.add_argument("--products", type=Path, required=True, help="JSON array of evidence-backed ProductSpec declarations")
    replay = commands.add_parser("replay-build-recipe", help="execute a bounded recipe trial in a detached generation")
    replay.add_argument("--run-id", required=True)
    replay.add_argument("--context", required=True, help="immutable context reference JSON")
    replay.add_argument("--candidate", type=Path, required=True)
    replay.add_argument("--prepared-image",
                        help="immutable approved image-preparation reference JSON; never builds an image")
    replay.add_argument("--offline", action="store_true", help="explicitly prohibit all fetching; no hidden image preparation")
    promote = commands.add_parser("promote-build-recipe", help="select a verified trial recipe for production reexecution")
    promote.add_argument("--run-id", required=True)
    promote.add_argument("--context", required=True, help="immutable context reference JSON")
    promote.add_argument("--trial", required=True, help="immutable trial reference JSON")

    logs = commands.add_parser("logs", help="read or follow the run-wide structured log")
    logs.add_argument("--run-id", required=True)
    logs.add_argument("--follow", action="store_true")
    logs.add_argument("--raw", action="store_true")
    for field in ("level", "job", "step", "task", "attempt"):
        logs.add_argument(f"--{field}")

    metrics = commands.add_parser("metrics", help="derive bounded operational metrics from telemetry")
    metrics.add_argument("--run-id", required=True)

    binary = commands.add_parser(
        "binary-decompile", help="decompile configured third-party binaries before a review is submitted")
    binary.add_argument("--binary", action="append", dest="binaries", metavar="ID",
                        help="configured binary id; repeatable; default is every configured binary")
    binary.add_argument("--force", action="store_true",
                        help="decompile again even when a verified publication exists")
    binary.add_argument("--verify-only", action="store_true",
                        help="verify existing publications without running Ghidra")

    acquire = commands.add_parser(
        "acquire-target",
        help="check out every pinned component of a configured review system (Git with submodules by "
             "default, Perforce, or a code-review export) in parallel into targets/<system>/<component>/")
    acquire.add_argument("--system", action="append", dest="systems", metavar="ID",
                         help="configured system id; repeatable; default is every configured system")
    acquire.add_argument("--component", action="append", dest="components", metavar="ID",
                         help="acquire only this component of the single --system; repeatable")
    acquire.add_argument("--verify-only", action="store_true",
                         help="re-check existing acquisitions against their manifests without fetching")

    pins = commands.add_parser(
        "update-image-pins",
        help="re-pin every configured image-ID pin to the image its tag resolves to on the local daemon")
    pins.add_argument("--write", action="store_true",
                      help="apply the edits; without it the planned edits are only printed")
    pins.add_argument("--include-manual", action="store_true",
                      help="also inspect enabled manual catalog images not referenced by configuration")

    add_signing_parser(commands)
    add_lean_parser(commands)

    commands.add_parser("schedules", help="print configured schedules")
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "select-job-tests":
        from appsec_review.development.test_selection import select_tests
        print(json.dumps(select_tests(Path.cwd(), args.job, kind=args.kind), sort_keys=True, indent=2))
        return 0
    if getattr(args, "admit_manual_poc", False) and (
            args.job_id != "job_final_publication_gate" or not args.upstream_from_run or not args.run_id):
        parser().error("--admit-manual-poc requires run job_final_publication_gate --run-id --upstream-from-run")
    if args.command == "signing":
        return run_signing(args, lambda: (
            load_config(args.config, profile=args.profile)
            if getattr(args, "all_pinned", False) else load_signing_config(args.config)))
    if args.command == "lean":
        return run_lean(args, lambda: load_config(args.config, profile=args.profile))
    if args.command == "update-image-pins":
        from appsec_review.config.loader import _config_source
        from appsec_review.container_runtime.build_executor import _run
        from appsec_review.jobs.job_image_pin_verification.pins import PinUpdateError, update_pins
        try:
            config_path = _config_source(args.config)
            report = update_pins(
                config_path=config_path, catalog_path=config_path.parent / "containers/catalog.toml",
                write=args.write, runner=_run, profile=args.profile, include_manual=args.include_manual)
        except (PinUpdateError, OSError, ValueError) as exc:
            print(json.dumps({"error": str(exc)}, sort_keys=True))
            return 1
        print(json.dumps(report, sort_keys=True, indent=2))
        return 1 if report["failures"] else 0
    if args.command == "quick-review":
        target_path = Path(args.target)
        if not target_path.exists():
            parser().error(f"target directory does not exist: {args.target}")
        if not target_path.is_dir():
            parser().error(f"target path is not a directory: {args.target}")
        if args.max_workers < 1:
            parser().error("--max-workers must be a positive integer")
        if args.force_decompile and not args.decompile_binaries:
            parser().error("--force-decompile requires --decompile-binaries")
        if args.profile and args.quick_profile and args.profile != args.quick_profile:
            parser().error(f"conflicting --profile values: {args.profile!r} vs {args.quick_profile!r}")
        explicit_profile = args.quick_profile or args.profile
        env_profile = os.environ.get("APPSEC_REVIEW_PROFILE") or None
        if explicit_profile is not None:
            args.profile = explicit_profile
        elif env_profile is not None:
            args.profile = env_profile
        elif args.run_id:
            preliminary = load_config(args.config)
            manifest_path = (
                preliminary.runtime.runs_dir / args.run_id / "data" / "configuration" / "manifest.json"
            )
            recorded_profile = None
            if manifest_path.is_file():
                recorded_sel = json.loads(manifest_path.read_text(encoding="utf-8")).get("selection", {})
                cand = recorded_sel.get("profile")
                if cand in PROFILES:
                    recorded_profile = cand
            args.profile = recorded_profile or QUICK_REVIEW_DEFAULT_PROFILE
        else:
            args.profile = QUICK_REVIEW_DEFAULT_PROFILE
    if args.command == "start" and args.profile is None and not os.environ.get("APPSEC_REVIEW_PROFILE"):
        if socket.gethostname().partition(".")[0].casefold() == "wsollers1":
            args.profile = "wsollers1-dev"
    compiler = getattr(args, "compiler_target", None)
    collection_only = getattr(args, "collection_only", False)
    no_build = bool(getattr(args, "no_build", False))
    choices = {name: getattr(args, name, None) for name in ("cbmc", "esbmc")}
    use_cbmc_env = True
    if collection_only and args.system is not None:
        parser().error("--collection-only requires an existing --target checkout")
    if args.command in {"run", "plan-resume", "resume", "plan-repair", "quick-review",
                        "build-failure-context", "check-dev-input",
                        "replay-build-recipe", "promote-build-recipe"} and getattr(args, "run_id", None):
        preliminary = load_config(args.config, profile=args.profile, _use_cbmc_env=False)
        manifest_path = (preliminary.runtime.runs_dir / args.run_id /
                         "data" / "configuration" / "manifest.json")
        if manifest_path.is_file():
            recorded = json.loads(manifest_path.read_text(encoding="utf-8")).get("selection", {})
            if recorded.get("collection_only"):
                raise ValueError("collection-only runs do not admit re-execution or standalone jobs; start a fresh run")
            compiler = recorded.get("compiler_target", "clang")
            recorded_no_build = bool(recorded.get("no_build", False))
            if no_build and not recorded_no_build:
                raise ValueError("cannot enable --no-build when resuming a build-enabled run; start a fresh run")
            no_build = recorded_no_build
            for name, choice in choices.items():
                recorded_choice = recorded.get(name) if type(recorded.get(name)) is bool else None
                if choice is not None and choice != recorded_choice:
                    raise ValueError(f"cannot change --{name}/--no-{name} selection when resuming an existing run; "
                                     "start a fresh run")
                choices[name] = recorded_choice
            use_cbmc_env = False
    config = load_config(args.config, profile=args.profile, compiler_target=compiler,
                         collection_only=collection_only, no_build=no_build,
                         **choices, _use_cbmc_env=use_cbmc_env)
    if args.command in {"export-github", "logs", "metrics", "plan-tools"}:
        from appsec_review.storage import refuse_archived
        refuse_archived(config.runtime.runs_dir / args.run_id)
    if args.command == "export-github":
        if not args.run_id or args.run_id in {".", ".."} or "/" in args.run_id or "\\" in args.run_id:
            parser().error(f"invalid --run-id: {args.run_id!r}")
        changed_lines: dict[str, set[int]] | None = None
        if args.diff_file is not None:
            if not args.diff_file.is_file():
                parser().error(f"diff file does not exist: {args.diff_file}")
            changed_lines = parse_unified_diff_changed_lines(
                args.diff_file.read_text(encoding="utf-8", errors="replace")
            )
        runs_root = config.runtime.runs_dir.resolve()
        run_root = (runs_root / args.run_id).resolve()
        if run_root.parent != runs_root or not run_root.is_dir():
            raise FileNotFoundError(f"run does not exist: {args.run_id}")
        manifest = export_github_bundle(
            run_root,
            output_dir=args.output_dir,
            repo=args.repo,
            commit_sha=args.commit_sha,
            ref=args.ref,
            pr_number=args.pr_number,
            changed_lines=changed_lines,
        )
        print(json.dumps(manifest, sort_keys=True, indent=2))
        return 0
    if args.command == "quick-review":
        target_root = Path(args.target).resolve()
        skipped_gates: list[str] = []
        if args.skip_preflight_gates:
            skipped_gates.extend(["job_image_pin_verification", "job_target_acquisition"])
        elif args.skip_image_pin_check:
            skipped_gates.append("job_image_pin_verification")

        effective_config = _apply_local_quick_review_overrides(
            config,
            disable_signing=not args.enforce_signing,
            disable_jobs=skipped_gates,
        )
        registry = builtin_registry()
        registry.require_matches(effective_config.jobs, surface="quick-review CLI")
        selected = active_job_ids(effective_config, (*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS))
        dependencies = _enabled_dependencies(selected)
        jobs = [registry.build(job_id) for job_id in selected]
        fingerprint = source_fingerprint(target_root)

        with _local_zero_signing_ceremony(args.enforce_signing):
            binary_prestage: Mapping[str, Any] | None = None
            binary_publications: Mapping[str, Any] | None = None
            if args.decompile_binaries:
                binary_prestage = prestage_binaries_for_target(
                    effective_config,
                    target_root,
                    force=args.force_decompile,
                    auto_discover=True,
                    authorization="cli:quick-review",
                )
            else:
                binary_publications = _inspect_configured_binary_publications(effective_config)

            graph = GraphRunner(
                effective_config,
                jobs,
                dependencies=dependencies,
                max_workers=args.max_workers,
            )
            outcome = graph.run(
                target_root=target_root,
                source_fingerprint=fingerprint,
                run_id=args.run_id,
                max_workers=args.max_workers,
            )

        run_id = str(outcome["run_id"])
        run_root = (effective_config.runtime.runs_dir / run_id).resolve()
        outputs = _resolve_quick_review_outputs(run_root)
        funnel = compute_run_funnel(run_root, dependencies=dependencies)
        costs = funnel.get("costs") if isinstance(funnel.get("costs"), Mapping) else {}
        summary: dict[str, Any] = {
            "run_id": run_id,
            "status": str(outcome["status"]),
            "profile": effective_config.profile,
            "no_build": effective_config.no_build,
            "max_workers": args.max_workers,
            "run_root": str(run_root),
            "outputs": outputs,
            "funnel_summary": {
                "build_mode": funnel.get("build_mode"),
                "context_condition": funnel.get("context_condition"),
                "stages": funnel.get("stages"),
                "stage_rows": funnel.get("stage_rows"),
                "sub_metrics": funnel.get("sub_metrics"),
                "estimated_usd_cost": costs.get("estimated_usd_cost"),
                "cost_per_confirmed_finding": costs.get("cost_per_confirmed_finding"),
                "truncation_and_exclusions": funnel.get("truncation_and_exclusions"),
            },
        }
        if binary_prestage is not None:
            summary["binary_prestage"] = binary_prestage
        elif binary_publications is not None:
            summary["binary_publications"] = binary_publications
        print(json.dumps(summary, sort_keys=True, indent=2))
        return 0
    if args.command == "check-dev-input":
        from appsec_review.runtime.development import check_lookup, lookup_function
        from appsec_review.storage import RunStore
        arguments = json.loads(args.args)
        if not isinstance(arguments, list):
            parser().error("--args must be a JSON array")
        outcome = check_lookup(config, RunStore(config.runtime.runs_dir).resolve(args.run_id), args.job,
                               lookup_function(args.lookup), arguments, original=args.original)
        if "result" in outcome:
            text = json.dumps(outcome["result"], sort_keys=True, default=repr)
            outcome["result"] = (json.loads(text) if len(text) <= args.max_chars
                                 else {"truncated": True, "chars": len(text), "head": text[:args.max_chars]})
        print(json.dumps(outcome, sort_keys=True, indent=2))
        return 0 if outcome["status"] == "returned" else 1
    if args.command == "plan-repair":
        from appsec_review.runtime.repair import plan_repair
        from appsec_review.storage import RunStore
        run_root = RunStore(config.runtime.runs_dir).resolve(args.run_id)
        registry = builtin_registry()
        registry.require_matches(config.jobs, surface="repair CLI")
        selected = active_job_ids(config, (*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS))
        if getattr(args, "restart_from_job", None) and args.restart_from_job not in selected:
            raise ValueError(f"cannot restart from disabled job: {args.restart_from_job}")
        jobs = [registry.build(job_id) for job_id in selected]
        fingerprint = source_fingerprint(args.target)
        document = plan_repair(
            config, run_root, jobs, fingerprint, target_root=args.target,
            restart_from_job=args.restart_from_job, dependencies=_enabled_dependencies(selected),
        )
        if VETTING_JOB_ID in document["reexecute_jobs"]:
            from appsec_review.review.issue_gate import planned_vetting, store_job
            document["vetting"] = planned_vetting(config.vetting, run_root, config.runtime.metadata_dir,
                                                  again=document["reexecute_jobs"],
                                                  store_job=store_job(json.loads(config.resolved_json)))
        print(json.dumps(document, sort_keys=True, indent=2))
        return 0
    if args.command in {"build-failure-context", "replay-build-recipe", "promote-build-recipe"}:
        from appsec_review.jobs.build_iterations import (
            captured_replay, decode_replay_context, failure_context, read_reference, select_promotion,
        )
        from appsec_review.jobs.build_recipe_replay import (
            CANDIDATE_SCHEMA, ImageResolution, RecipeCandidate, replay_recipe,
        )
        from appsec_review.jobs.build_workspace import BuildWorkspace, ProductSpec
        from appsec_review.storage import RunStore
        run_root = RunStore(config.runtime.runs_dir).resolve(args.run_id)
        manifest = json.loads((run_root / "data/configuration/manifest.json").read_bytes())
        if config.resolved_sha256 != manifest["resolved_sha256"]:
            raise ValueError("recipe recovery configuration differs from its frozen run")
        if args.command == "build-failure-context":
            result = failure_context(run_root, args.node_id, json.loads(args.products.read_bytes()))
        else:
            context_document = read_reference(run_root, json.loads(args.context))
            context = decode_replay_context(context_document)
            if context.run_id != run_root.name:
                raise ValueError("recipe context belongs to another application run")
            if args.command == "promote-build-recipe":
                result = select_promotion(run_root, context_document, json.loads(args.trial))
            else:
                value = json.loads(args.candidate.read_bytes())
                if value.pop("schema", None) != CANDIDATE_SCHEMA:
                    raise ValueError("recipe candidate schema is unsupported")
                if value.get("products") is not None:
                    value["products"] = tuple(ProductSpec(**item) for item in value["products"])
                value["evidence"] = tuple(value["evidence"])
                image_builder = None
                if args.prepared_image:
                    from appsec_review.container_runtime import BuildProfile
                    image_evidence = json.loads(args.prepared_image)
                    approval = read_reference(run_root, image_evidence)
                    resolution = ImageResolution(BuildProfile(**approval["profile"]), image_evidence)
                    image_builder = lambda *_: resolution
                result = replay_recipe(
                    BuildWorkspace(run_root), context, RecipeCandidate(**value),
                    network_offline=args.offline,
                    approved_image_builder=image_builder,
                    execute=lambda invocation: captured_replay(config, context, invocation))
                print(json.dumps(result, sort_keys=True))
                return 0 if read_reference(run_root, result).get("status") == "SUCCEEDED" else 1
        print(json.dumps(result, sort_keys=True))
        return 0
    if args.command == "schedules":
        schedules = {
            job_id: {
                "enabled": job.schedule.enabled,
                "cron": job.schedule.cron,
                "timezone": job.schedule.timezone,
            }
            for job_id, job in config.jobs.items()
            if job.schedule is not None
        }
        print(json.dumps(schedules, sort_keys=True))
        return 0

    if args.command == "binary-decompile":
        from appsec_review.binary_decompilation import (
            DecompilationError, PublicationError, decompile_binary, verify_binary)
        settings = config.binary_decompilation
        requests = [settings.binary(binary_id) for binary_id in args.binaries] if args.binaries             else list(settings.binaries)
        if not requests:
            parser().error("no binaries are configured under [[binary_decompilation.binaries]]")
        results, failed = [], False
        for request in requests:
            common = {"repository_root": config.runtime.repository_root,
                      "data_dir": config.runtime.data_dir, "settings": settings, "request": request}
            try:
                results.append({"status": "PUBLISHED", **(
                    verify_binary(**common) if args.verify_only
                    else decompile_binary(**common, force=args.force))})
            except (DecompilationError, PublicationError, ValueError, RuntimeError, OSError) as exc:
                failed = True
                results.append({"status": getattr(exc, "status", "REFUSED"), "binary_id": request.binary_id,
                                "binary_sha256": request.sha256, "error": str(exc),
                                "evidence": str(getattr(exc, "evidence", None) or "") or None})
        print(json.dumps(results, sort_keys=True, indent=2))
        return 1 if failed else 0

    if args.command == "acquire-target":
        from appsec_review.target_acquisition.acquire import acquire_system, verify_system
        settings = config.target_acquisition
        if args.components and (not args.systems or len(args.systems) != 1):
            parser().error("--component requires exactly one --system")
        if args.components and args.verify_only:
            parser().error("--verify-only checks every component of the system")
        try:
            systems = [settings.system(system_id) for system_id in args.systems] if args.systems \
                else list(settings.systems)
            for component_id in args.components or ():
                systems[0].component(component_id)
        except KeyError as exc:
            parser().error(str(exc.args[0]))
        if not systems:
            parser().error("no systems are configured under [[target_acquisition.systems]]")
        common = {"repository_root": config.runtime.repository_root, "settings": settings}
        results = [verify_system(**common, system=system) if args.verify_only
                   else acquire_system(**common, system=system, components=args.components)
                   for system in systems]
        print(json.dumps(results, sort_keys=True, indent=2))
        statuses = {item["status"] for item in results}
        if statuses <= {"COMPLETE", "VERIFIED"} and not any(item["gaps"] for item in results):
            return 0
        return 2 if statuses <= {"COMPLETE", "PARTIAL", "VERIFIED"} else 1

    if args.command == "logs":
        from appsec_review.observability import PipelineLog
        path = config.runtime.runs_dir / args.run_id
        logger = PipelineLog(path)
        seen = 0
        while True:
            records, torn = logger.read()
            filters = {"level": args.level, "job_id": args.job, "step_id": args.step,
                       "task_id": args.task, "attempt_id": args.attempt}
            for record in records[seen:]:
                if all(value is None or str(record.get(key)) == value for key, value in filters.items()):
                    print(json.dumps(record, sort_keys=True) if args.raw else
                          f"{record['sequence']:06d} {record['level']:<5} {record['job_id']} "
                          f"{record['event_type']} {record['message']}")
            seen = len(records)
            if torn:
                print("warning: ignored a torn final log record", file=__import__("sys").stderr)
            if not args.follow:
                if not records:
                    print(f"no pipeline log records for run {args.run_id}", file=__import__("sys").stderr)
                return 0
            time.sleep(0.5)

    if args.command == "metrics":
        from appsec_review.observability import write_run_metrics
        print(json.dumps(write_run_metrics(config.runtime.runs_dir / args.run_id), sort_keys=True, indent=2))
        return 0

    if args.command == "plan-tools":
        from appsec_review.jobs.job_evidence_collection import plan_applicability
        run_root = config.runtime.runs_dir / args.run_id
        print(json.dumps(plan_applicability(run_root), sort_keys=True, indent=2))
        return 0

    if args.command in {"start", "plan-resume", "resume"}:
        registry = builtin_registry()
        registry.require_matches(config.jobs, surface="CLI")
        selected = active_job_ids(config, (*GRAPH_JOB_IDS, *POST_INDEX_JOB_IDS))
        if config.collection_graph is not None:
            selected = tuple(config.collection_graph)
        restart_from = getattr(args, "restart_from_job", None)
        if restart_from and restart_from not in selected:
            raise ValueError(f"cannot restart from disabled job: {restart_from}")
        jobs = [registry.build(job_id) for job_id in selected]
        if args.system is not None:
            from appsec_review.runtime.launch import SYSTEM_ENVIRONMENT
            try:
                config.target_acquisition.system(args.system)
            except KeyError as exc:
                parser().error(str(exc.args[0]))
            if "job_target_acquisition" not in selected:
                parser().error("--system requires job_target_acquisition to be enabled")
            # The acquisition gate reads the requested system from the environment, as every driver does.
            os.environ[SYSTEM_ENVIRONMENT] = args.system
            args.target = (config.runtime.repository_root / config.target_acquisition.targets_dir /
                           args.system).absolute()
            fingerprint = None
        else:
            fingerprint = source_fingerprint(args.target)
        dependencies = config.collection_graph
        if dependencies is None:
            dependencies = _enabled_dependencies(selected)
        graph = GraphRunner(config, jobs, dependencies=dependencies)
        if args.command == "plan-resume":
            decisions = graph.plan(args.run_id, fingerprint, restart_from_job=restart_from,
                                   target_root=args.target)
            rows = {item.job_id: item.as_dict() for item in decisions}
            again = {item.job_id for item in decisions if item.action != "REUSE"}
            if VETTING_JOB_ID in again:
                from appsec_review.review.issue_gate import planned_vetting, store_job
                from appsec_review.storage import RunStore
                rows[VETTING_JOB_ID]["vetting"] = planned_vetting(
                    config.vetting, RunStore(config.runtime.runs_dir).resolve(args.run_id),
                    config.runtime.metadata_dir, again=again, store_job=store_job(json.loads(config.resolved_json)))
            print(json.dumps(list(rows.values()), sort_keys=True, indent=2))
            return 0
        outcome = graph.run(target_root=args.target, source_fingerprint=fingerprint,
                            run_id=getattr(args, "run_id", None),
                            restart_from_job=restart_from)
        summary = {"run_id": outcome["run_id"], "status": outcome["status"],
                   **({"collection": outcome["collection"]} if collection_only else {}),
                   "decisions": outcome["decisions"],
                   "jobs": {job_id: {"attempt_id": value.get("attempt_id") or value.get("status", {}).get("attempt_id"),
                                      "decision": value["decision"]}
                            for job_id, value in outcome["jobs"].items()}}
        print(json.dumps(summary, sort_keys=True))
        return 0

    if not job_is_enabled(config, args.job_id) and args.job_id not in MANUAL_JOB_IDS:
        raise ValueError(f"job is disabled by configuration: {args.job_id}")
    from appsec_review.orchestration.topology import describe_wave1, required_upstreams, verify_completed_upstreams
    from appsec_review.runtime.launch import configured_target, launch, launch_inputs
    from appsec_review.storage import RunStore

    registry = builtin_registry()
    registry.require_matches(config.jobs, surface="CLI")
    job = registry.build(args.job_id)
    if args.upstream_from_run:
        if not args.run_id:
            parser().error("--upstream-from-run requires --run-id")
        included = MANUAL_JOB_IDS & {args.job_id}
        if args.admit_manual_poc:
            included = included | {"job_poc_generation"}
        required = required_upstreams(describe_wave1(config, registry, include=included), args.job_id)
        verify_completed_upstreams(RunStore(config.runtime.runs_dir).resolve(args.run_id), required)
    if args.job_id == "job_build_iteration":
        if not args.run_id or not args.iteration_request:
            parser().error("job_build_iteration requires --run-id and --iteration-request")
        from appsec_review.jobs.build_iterations import read_reference
        from appsec_review.jobs.job_build_iteration.job import invoke_registered_iteration
        reference = json.loads(args.iteration_request)
        run_root = RunStore(config.runtime.runs_dir).resolve(args.run_id)
        request = read_reference(run_root, reference)
        manifest = json.loads((run_root / "data/configuration/manifest.json").read_bytes())
        if config.resolved_sha256 != manifest["resolved_sha256"]:
            raise ValueError("iteration worker configuration differs from its frozen run")
        outcome = invoke_registered_iteration(run_root, reference, request["display_label"])
    else:
        if args.iteration_request:
            parser().error("--iteration-request is only valid for job_build_iteration")
        inputs = launch_inputs(job, target=args.target or configured_target(
                                   config.runtime.repository_root, config.target_acquisition.targets_dir))
        outcome = launch(JobRunner(config), job, inputs, run_id=args.run_id, trigger=args.trigger)
    print(json.dumps(outcome, sort_keys=True))
    return 0
