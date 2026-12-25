"""Offline ``tool-lean`` Lake build, ``leanchecker`` kernel replay, axiom audit, and negative controls."""
from __future__ import annotations

from collections.abc import Sequence
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
from typing import Any

from appsec_review.interchange import GapCode, ProducerGap, producer_gap
from appsec_review.jobs.artifacts import LEAN_BUILD_CACHE, LEAN_FORMALIZATION_TOOL_IO
from appsec_review.lean.contracts import (
    ALLOWED_STANDARD_AXIOMS,
    FORBIDDEN_AXIOMS,
    LeanFormalizationSettings,
    parse_print_axioms,
)
from appsec_review.lean.fault_barrier import record_lean_gap
from appsec_review.lean.runner import NOT_RUN_STATUSES, LeanCommandOutcome
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext


def safe_record_lean_gap(
    job_ctx: JobContext,
    message: str,
    *,
    unit_id: str = "job.execute",
    scope_id: str | None = None,
    code: GapCode = GapCode.PRODUCER_REPORTED_GAP,
    category: str = "tool_unavailable",
    retryable: bool = False,
) -> tuple[ProducerGap, str]:
    """Invoke shared ``record_lean_gap`` with clean fallback if ``producer_gap`` rejects ``category``."""
    try:
        return record_lean_gap(
            job_ctx,
            message,
            unit_id=unit_id,
            scope_id=scope_id,
            code=code,
            category=category,
            retryable=retryable,
        )
    except TypeError:
        bounded = (
            str(message).strip()[:480]
            or f"{job_ctx.config.job_id} encountered an unspecified Lean fault"
        )
        gap_dict = producer_gap(
            code,
            bounded,
            unit_id=unit_id,
            scope_id=scope_id,
            retryable=retryable,
        )
        recorded = job_ctx.record_gap(
            gap_dict,
            unit_id=unit_id,
            scope_id=scope_id,
            code=code.value,
            category=category,
            retryable=retryable,
        )
        return recorded, bounded

AXIOM_AUDIT_FILENAME = "_AppsecAxiomAudit.lean"
CONTAINER_EXECUTION_SCHEMA = "appsec-review/container-execution/1"

MAX_WORKSPACE_FILE_BYTES = 8 * 1024 * 1024
MAX_WORKSPACE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_WORKSPACE_FILES = 2048

_LEAN_IDENT_RE = re.compile(r"^[A-Za-z_«][A-Za-z0-9_'«»?!.]*$")
_DECL_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?P<priv>private\s+)?(?:(?:protected|noncomputable)\s+)*"
    r"(?:theorem|lemma)\s+(?P<name>[A-Za-z_«][A-Za-z0-9_'«»?!.]*)"
)
_NS_RE = re.compile(r"^\s*namespace\s+([A-Za-z_«][A-Za-z0-9_'«»?!.]*)\s*$")
_SEC_RE = re.compile(r"^\s*(?:noncomputable\s+)?section(?:\s+([A-Za-z_«][A-Za-z0-9_'«»?!.]*))?\s*$")
_MUTUAL_RE = re.compile(r"^\s*mutual\s*$")
_END_RE = re.compile(r"^\s*end(?:\s+([A-Za-z_«][A-Za-z0-9_'«»?!.]*))?\s*$")
_FORBIDDEN_TACTIC_RE = re.compile(r"(?<![A-Za-z0-9_'])(native_decide|bv_decide)(?![A-Za-z0-9_'])")


def strip_lean_comments(text: str) -> str:
    """Remove ``--`` line comments and nested ``/- ... -/`` block comments while preserving strings."""
    out: list[str] = []
    idx = 0
    length = len(text)
    depth = 0
    in_str = False
    while idx < length:
        ch = text[idx]
        nxt = text[idx + 1] if idx + 1 < length else ""
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                idx += 2
                continue
            if ch == "-" and nxt == "/":
                depth -= 1
                idx += 2
                continue
            if ch == "\n":
                out.append("\n")
            idx += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and idx + 1 < length:
                out.append(text[idx + 1])
                idx += 2
                continue
            if ch == '"':
                in_str = False
            idx += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            idx += 1
            continue
        if ch == "/" and nxt == "-":
            depth = 1
            idx += 2
            continue
        if ch == "-" and nxt == "-":
            while idx < length and text[idx] != "\n":
                idx += 1
            continue
        out.append(ch)
        idx += 1
    return "".join(out)


def scan_lean_declarations_and_tactics(lake_dir: Path) -> tuple[list[str], list[str]]:
    """Scan ``.lean`` files in ``lake_dir`` for exported ``theorem``/``lemma`` names and forbidden tactics."""
    declarations: list[str] = []
    seen_decls: set[str] = set()
    forbidden_tactics: set[str] = set()

    lean_files = sorted(
        p
        for p in lake_dir.rglob("*.lean")
        if ".lake" not in p.parts
        and p.name not in {"lakefile.lean", AXIOM_AUDIT_FILENAME}
        and not p.is_symlink()
        and p.is_file()
    )
    for lean_file in lean_files:
        raw_text = lean_file.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_lean_comments(raw_text)
        for tac_match in _FORBIDDEN_TACTIC_RE.finditer(cleaned):
            forbidden_tactics.add(tac_match.group(1))

        stack: list[tuple[str, str]] = []
        for line in cleaned.splitlines():
            m_ns = _NS_RE.match(line)
            if m_ns is not None:
                for part in m_ns.group(1).split("."):
                    stack.append(("ns", part))
                continue
            m_sec = _SEC_RE.match(line)
            if m_sec is not None:
                stack.append(("sec", m_sec.group(1) or ""))
                continue
            if _MUTUAL_RE.match(line) is not None:
                stack.append(("mutual", ""))
                continue
            m_end = _END_RE.match(line)
            if m_end is not None:
                target = m_end.group(1)
                if not target:
                    if stack:
                        stack.pop()
                else:
                    for part in reversed(target.split(".")):
                        if stack and stack[-1][1] == part:
                            stack.pop()
                continue
            m_decl = _DECL_RE.match(line)
            if m_decl is not None and not m_decl.group("priv"):
                ns_prefix = [val for kind, val in stack if kind == "ns"]
                qual_name = ".".join([*ns_prefix, m_decl.group("name")])
                if _LEAN_IDENT_RE.fullmatch(qual_name) and qual_name not in seen_decls:
                    seen_decls.add(qual_name)
                    declarations.append(qual_name)
    return declarations, sorted(forbidden_tactics)


def generate_axiom_audit_source(roots: Sequence[str], declarations: Sequence[str]) -> str:
    """Render ``_AppsecAxiomAudit.lean`` importing ``roots`` and printing axioms for ``declarations``."""
    lines: list[str] = []
    for root in roots:
        clean_root = str(root).strip()
        if _LEAN_IDENT_RE.fullmatch(clean_root):
            lines.append(f"import {clean_root}")
    if lines:
        lines.append("")
    for decl in declarations:
        clean_decl = str(decl).strip()
        if _LEAN_IDENT_RE.fullmatch(clean_decl):
            lines.append(f"#print axioms {clean_decl}")
    lines.append("")
    return "\n".join(lines)


def copy_formalization_workspace(
    formalization_src: Path,
    workspace_dest: Path,
    *,
    resolved_target_root: Path,
) -> tuple[bool, list[str]]:
    """Copy regular files from ``formalization_src`` into ``workspace_dest`` rejecting symlinks and bounds."""
    issues: list[str] = []
    file_count = 0
    total_bytes = 0
    workspace_dest.mkdir(parents=True, exist_ok=True)

    for dirpath_str, dirnames, filenames in os.walk(formalization_src, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in {".lake", ".git", "__pycache__"}:
                continue
            cand_dir = dirpath / dname
            try:
                dst = cand_dir.lstat()
            except OSError as exc:
                issues.append(f"formalization directory stat failed ({dname}): {type(exc).__name__}")
                continue
            if stat.S_ISLNK(dst.st_mode):
                rel = cand_dir.relative_to(formalization_src).as_posix()
                issues.append(f"symlink directory rejected in formalization workspace: {rel}")
                continue
            if not cand_dir.resolve().is_relative_to(resolved_target_root):
                issues.append(f"directory escapes target_root: {dname}")
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        rel_dir = dirpath.relative_to(formalization_src)
        dest_dir = workspace_dest / rel_dir
        dest_dir.mkdir(parents=True, exist_ok=True)

        for fname in sorted(filenames):
            if fname == AXIOM_AUDIT_FILENAME:
                continue
            src_file = dirpath / fname
            rel_file = src_file.relative_to(formalization_src).as_posix()
            try:
                fst = src_file.lstat()
            except OSError as exc:
                issues.append(f"formalization file stat failed ({rel_file}): {type(exc).__name__}")
                continue
            if stat.S_ISLNK(fst.st_mode):
                issues.append(f"symlink file rejected in formalization workspace: {rel_file}")
                continue
            if not stat.S_ISREG(fst.st_mode):
                issues.append(f"non-regular file rejected in formalization workspace: {rel_file}")
                continue
            if not src_file.resolve().is_relative_to(resolved_target_root):
                issues.append(f"file escapes target_root: {rel_file}")
                continue
            if fst.st_size > MAX_WORKSPACE_FILE_BYTES:
                issues.append(
                    f"formalization file {rel_file} exceeds {MAX_WORKSPACE_FILE_BYTES} byte limit"
                )
                return False, issues
            file_count += 1
            total_bytes += fst.st_size
            if file_count > MAX_WORKSPACE_FILES or total_bytes > MAX_WORKSPACE_TOTAL_BYTES:
                issues.append("formalization workspace exceeds total file or byte limit")
                return False, issues
            shutil.copyfile(src_file, dest_dir / fname)

    return True, issues


def copy_compiled_cache(host_lake_dir: Path, cache_out_dir: Path) -> int:
    """Copy compiled Lake package (including ``.lake/build`` ``.olean``/``.ilean``) to ``LEAN_BUILD_CACHE``."""
    copied = 0
    cache_out_dir.mkdir(parents=True, exist_ok=True)
    for dirpath_str, dirnames, filenames in os.walk(host_lake_dir, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d != ".git" and not (dirpath / d).is_symlink()
        ]
        rel_dir = dirpath.relative_to(host_lake_dir)
        target_dir = cache_out_dir / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for fname in sorted(filenames):
            if fname == AXIOM_AUDIT_FILENAME:
                continue
            src_file = dirpath / fname
            try:
                fst = src_file.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                continue
            shutil.copyfile(src_file, target_dir / fname)
            copied += 1
    return copied


def _record_tool_io(
    unit: UnitContext,
    step_slug: str,
    argv: Sequence[str],
    outcome: LeanCommandOutcome,
) -> None:
    if outcome.receipt_path is not None and outcome.receipt_path.is_file():
        unit.job.write_bytes(
            LEAN_FORMALIZATION_TOOL_IO,
            f"{step_slug}/receipt.json",
            outcome.receipt_path.read_bytes(),
        )
    else:
        unit.job.write_json(
            LEAN_FORMALIZATION_TOOL_IO,
            f"{step_slug}/receipt.json",
            {
                "schema": CONTAINER_EXECUTION_SCHEMA,
                "step": step_slug,
                "argv": [str(item) for item in argv],
                "ok": outcome.ok,
                "status": outcome.status,
                "exit_code": outcome.exit_code,
                "error_detail": outcome.error_detail,
            },
        )
    if outcome.stdout:
        unit.job.write_text(LEAN_FORMALIZATION_TOOL_IO, f"{step_slug}/stdout.txt", outcome.stdout)
    if outcome.stderr:
        unit.job.write_text(LEAN_FORMALIZATION_TOOL_IO, f"{step_slug}/stderr.txt", outcome.stderr)


def _outcome_gap_category(outcome: LeanCommandOutcome, default_category: str) -> str:
    if outcome.status in {*NOT_RUN_STATUSES, "oom", "timeout"}:
        return outcome.status
    return default_category


def _failed(outcome: LeanCommandOutcome) -> str:
    return "could not run" if outcome.status in NOT_RUN_STATUSES else "failed"


def _collect_forbidden_axioms(output_text: str) -> tuple[dict[str, tuple[str, ...]], set[str]]:
    parsed = parse_print_axioms(output_text)
    bad: set[str] = set()
    for _decl, axioms in parsed.items():
        for ax in axioms:
            if ax in FORBIDDEN_AXIOMS or ax not in ALLOWED_STANDARD_AXIOMS:
                bad.add(ax)
    return parsed, bad


def run_replay_and_audit(
    unit: UnitContext,
    *,
    runner: Any,
    settings: LeanFormalizationSettings,
    target_root: Path,
    formalization_subdir: str,
    lake_rel_in_form: str,
    roots: Sequence[str],
    negative_control_rel_paths: Sequence[str],
) -> dict[str, Any]:
    """Execute ``lake build``, ``leanchecker``, axiom audit, and negative controls in ``tool-lean``."""
    gaps: list[dict[str, Any]] = []
    gap_messages: list[str] = []

    def _emit_gap(message: str, *, category: str, scope_id: str | None = None) -> None:
        rec, bounded = safe_record_lean_gap(
            unit.job,
            message,
            unit_id=unit.unit_id,
            scope_id=scope_id,
            category=category,
            retryable=False,
        )
        gaps.append(rec.as_dict())
        gap_messages.append(bounded)

    scratch_dir = unit.unit_root / "scratch"
    empty_target = unit.unit_root / "empty_target"
    workspace_form_dir = scratch_dir / "workspace" / "formalization"

    build_verified = False
    leanchecker_verified = False
    axiom_audit: dict[str, Any] = {
        "checked": False,
        "passed": False,
        "forbidden_axioms_found": [],
        "declarations_audited": 0,
    }
    negative_controls: list[dict[str, Any]] = []
    cache_published = False

    try:
        resolved_target = target_root.resolve()
        form_src = target_root / formalization_subdir
        copied_ok, copy_issues = copy_formalization_workspace(
            form_src,
            workspace_form_dir,
            resolved_target_root=resolved_target,
        )
        for issue in copy_issues:
            _emit_gap(issue, category="workspace_copy")
        if not copied_ok:
            return {
                "build_verified": False,
                "leanchecker_verified": False,
                "axiom_audit": axiom_audit,
                "negative_controls": negative_controls,
                "cache_published": False,
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": "COMPLETED_WITH_GAPS",
            }

        if lake_rel_in_form in {"", "."}:
            host_lake_dir = workspace_form_dir
            container_lake_dir = "/scratch/workspace/formalization"
        else:
            host_lake_dir = workspace_form_dir / lake_rel_in_form
            container_lake_dir = f"/scratch/workspace/formalization/{lake_rel_in_form}"

        # 1) lake build
        build_argv = ("/opt/lean/bin/lake", "build")
        build_out = runner.execute(
            build_argv,
            target_mount_dir=empty_target,
            scratch_dir=scratch_dir,
            working_directory=container_lake_dir,
        )
        _record_tool_io(unit, "01_lake_build", build_argv, build_out)
        if not build_out.ok:
            _emit_gap(
                f"lake build {_failed(build_out)} ({build_out.status}): {build_out.error_detail or 'nonzero exit'}",
                category=_outcome_gap_category(build_out, "build_failed"),
            )
            return {
                "build_verified": False,
                "leanchecker_verified": False,
                "axiom_audit": axiom_audit,
                "negative_controls": negative_controls,
                "cache_published": False,
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": "COMPLETED_WITH_GAPS",
            }
        build_verified = True

        # 2) leanchecker kernel replay
        if settings.require_leanchecker:
            chk_argv = ("/opt/lean/bin/lake", "env", "/opt/lean/bin/leanchecker")
            chk_out = runner.execute(
                chk_argv,
                target_mount_dir=empty_target,
                scratch_dir=scratch_dir,
                working_directory=container_lake_dir,
            )
            _record_tool_io(unit, "02_leanchecker", chk_argv, chk_out)
            if not chk_out.ok:
                _emit_gap(
                    f"leanchecker kernel replay {_failed(chk_out)} ({chk_out.status}): {chk_out.error_detail or 'nonzero exit'}",
                    category=_outcome_gap_category(chk_out, "leanchecker_failed"),
                )
            else:
                leanchecker_verified = True

        # 3) Axiom & forbidden-tactic audit (_AppsecAxiomAudit.lean)
        declarations, source_forbidden_tactics = scan_lean_declarations_and_tactics(host_lake_dir)
        effective_roots = list(roots)
        if not effective_roots:
            effective_roots = sorted(
                p.stem
                for p in host_lake_dir.glob("*.lean")
                if p.is_file() and not p.is_symlink() and p.name not in {"lakefile.lean", AXIOM_AUDIT_FILENAME}
            )
        audit_file = host_lake_dir / AXIOM_AUDIT_FILENAME
        try:
            audit_source = generate_axiom_audit_source(effective_roots, declarations)
            audit_file.write_text(audit_source, encoding="utf-8")
            audit_argv = (
                "/opt/lean/bin/lake",
                "env",
                "/opt/lean/bin/lean",
                *runner.lean_flags(),
                AXIOM_AUDIT_FILENAME,
            )
            audit_out = runner.execute(
                audit_argv,
                target_mount_dir=empty_target,
                scratch_dir=scratch_dir,
                working_directory=container_lake_dir,
            )
            _record_tool_io(unit, "03_axiom_audit", audit_argv, audit_out)
        finally:
            audit_file.unlink(missing_ok=True)

        parsed_axioms, forbidden_from_print = _collect_forbidden_axioms(
            f"{audit_out.stdout}\n{audit_out.stderr}"
        )
        all_forbidden = sorted(forbidden_from_print | set(source_forbidden_tactics))[:128]
        audited_count = len(parsed_axioms) if parsed_axioms else len(declarations)
        audit_passed = bool(audit_out.ok) and not all_forbidden
        audit_ran = audit_out.status not in NOT_RUN_STATUSES
        axiom_audit = {
            "checked": audit_ran,
            "passed": audit_passed,
            "forbidden_axioms_found": all_forbidden,
            "declarations_audited": audited_count if audit_ran else 0,
        }
        if not audit_out.ok:
            _emit_gap(
                f"Lean axiom audit {_failed(audit_out)} ({audit_out.status}): {audit_out.error_detail or 'nonzero exit'}",
                category=_outcome_gap_category(audit_out, "axiom_audit_failed"),
            )
        elif all_forbidden:
            _emit_gap(
                f"Lean axiom audit detected forbidden axioms/tactics: {', '.join(all_forbidden)}",
                category="forbidden_axiom",
            )

        # 4) Negative controls (counterexamples/*.lean)
        form_prefix = PurePosixPath(formalization_subdir)
        for idx, neg_target_rel in enumerate(negative_control_rel_paths[: settings.max_negative_controls]):
            neg_pure = PurePosixPath(neg_target_rel)
            try:
                rel_inside_form = neg_pure.relative_to(form_prefix)
            except ValueError:
                rel_inside_form = neg_pure
            neg_host_file = workspace_form_dir.joinpath(*rel_inside_form.parts)
            if not neg_host_file.is_file():
                negative_controls.append(
                    {"path": neg_target_rel[:512], "passed": False, "forbidden_axioms": []}
                )
                _emit_gap(
                    f"negative control missing in scratch workspace: {neg_target_rel}",
                    category="negative_control_failed",
                    scope_id=neg_target_rel,
                )
                continue

            neg_cleaned = strip_lean_comments(
                neg_host_file.read_text(encoding="utf-8", errors="replace")
            )
            neg_tactics = {m.group(1) for m in _FORBIDDEN_TACTIC_RE.finditer(neg_cleaned)}
            rel_from_lake = Path(os.path.relpath(neg_host_file, host_lake_dir)).as_posix()
            neg_argv = (
                "/opt/lean/bin/lake",
                "env",
                "/opt/lean/bin/lean",
                *runner.lean_flags(),
                rel_from_lake,
            )
            neg_out = runner.execute(
                neg_argv,
                target_mount_dir=empty_target,
                scratch_dir=scratch_dir,
                working_directory=container_lake_dir,
            )
            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", neg_pure.stem)[:48]
            _record_tool_io(unit, f"04_negative_{idx:02d}_{safe_stem}", neg_argv, neg_out)
            if neg_out.status in NOT_RUN_STATUSES:
                # Listing it with "passed": False would report a failed control. The gap names what is missing.
                _emit_gap(
                    f"negative control {neg_target_rel} could not run: {neg_out.error_detail or neg_out.status}",
                    category=neg_out.status,
                    scope_id=neg_target_rel,
                )
                continue

            _, neg_bad_axioms = _collect_forbidden_axioms(f"{neg_out.stdout}\n{neg_out.stderr}")
            neg_forbidden = sorted(neg_bad_axioms | neg_tactics)[:32]
            neg_passed = bool(neg_out.ok) and not neg_forbidden
            negative_controls.append(
                {
                    "path": neg_target_rel[:512],
                    "passed": neg_passed,
                    "forbidden_axioms": neg_forbidden,
                }
            )
            if not neg_passed:
                detail = (
                    f"forbidden axioms {', '.join(neg_forbidden)}"
                    if neg_forbidden
                    else (neg_out.error_detail or neg_out.status)
                )
                _emit_gap(
                    f"negative control {neg_target_rel} failed: {detail}",
                    category=_outcome_gap_category(neg_out, "negative_control_failed"),
                    scope_id=neg_target_rel,
                )

        leanchecker_ok = (not settings.require_leanchecker) or leanchecker_verified
        negatives_ok = all(item["passed"] for item in negative_controls)
        if build_verified and leanchecker_ok and axiom_audit["passed"] and negatives_ok and not gaps:
            cache_dir = unit.job.output_dir(LEAN_BUILD_CACHE)
            copy_compiled_cache(host_lake_dir, cache_dir)
            cache_published = True

        return {
            "build_verified": build_verified,
            "leanchecker_verified": leanchecker_verified,
            "axiom_audit": axiom_audit,
            "negative_controls": negative_controls,
            "cache_published": cache_published,
            "gaps": gaps,
            "gap_messages": gap_messages,
            "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED",
        }
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        shutil.rmtree(empty_target, ignore_errors=True)
