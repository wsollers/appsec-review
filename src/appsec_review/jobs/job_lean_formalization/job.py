"""``job_lean_formalization`` — non-halting baseline Lean 4 formalization verifier and cache publisher."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import inspect
import json
from pathlib import Path
import re
import stat
import tomllib
import traceback
from typing import Any

from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.artifacts import (
    CATALOG_DOCUMENTS,
    COMPONENTS,
    LEAN_BUILD_CACHE,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FORMALIZATION_TOOL_IO,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_DOCUMENTS,
)
from appsec_review.lean.contracts import (
    LEAN_FORMALIZATION_JOB,
    LEAN_FORMALIZATION_JOB_SCHEMA,
    LEAN_FORMALIZATION_SUMMARY_SCHEMA,
    LeanFileCoverageStatus,
    LeanFormalizationSettings,
    LeanFormalizationStatus,
    validate_lean_document,
)
from appsec_review.lean.fault_barrier import (
    wrap_non_halting_job,
    wrap_non_halting_unit,
)
from appsec_review.lean.runner import LeanContainerRunner, fleet_or_local
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.runtime.job import Job, JobContext
from appsec_review.runtime.units import Unit, UnitContext, UnitExecutor

from .audit import run_replay_and_audit, safe_record_lean_gap
from .coverage_parser import build_empty_coverage_document, parse_formalization_coverage
from .excerpts import ExcerptVerificationSummary, verify_source_excerpts

JOB_ID = LEAN_FORMALIZATION_JOB
PRODUCES = (
    LEAN_FORMALIZATION_SUMMARY,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_BUILD_CACHE,
    LEAN_FORMALIZATION_TOOL_IO,
)
CONSUMES = (
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_DOCUMENTS,
    COMPONENTS,
    CATALOG_DOCUMENTS,
)
TOPOLOGY = {
    "discover": ("formalization_package",),
    "verify": ("source_excerpts",),
    "build": ("replay_and_audit",),
    "acceptance": ("publish_handoff",),
}

SUMMARY_FILENAME = "lean-formalization-summary.json"
COVERAGE_FILENAME = "lean-formalization-coverage.json"
SUMMARY_SCHEMA_FILE = "lean-formalization-summary.schema.json"
COVERAGE_SCHEMA_FILE = "lean-formalization-coverage.schema.json"

_DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[4]
_LAKE_LEAN_PKG_RE = re.compile(r"(?m)^\s*package\s+[«\"]?([A-Za-z0-9_.-]+)[»\"]?")
_LAKE_LEAN_LIB_RE = re.compile(
    r"(?m)^\s*(?:@\[[^\]]*\]\s*)*lean_lib\s+[«\"]?([A-Za-z0-9_.-]+)[»\"]?"
)


def _resolve_repo_root(explicit_root: Path | None, context_root: Path) -> Path:
    if explicit_root is not None:
        return Path(explicit_root).resolve()
    candidate = Path(context_root).resolve()
    if (candidate / "docs" / "schemas" / "lean").is_dir():
        return candidate
    return _DEFAULT_REPO_ROOT


def _load_settings(job_ctx: JobContext, *, unit_id: str) -> tuple[LeanFormalizationSettings, list[dict[str, Any]], list[str]]:
    gaps: list[dict[str, Any]] = []
    messages: list[str] = []
    try:
        return LeanFormalizationSettings.from_mapping(job_ctx.config.settings), gaps, messages
    except Exception as exc:  # noqa: BLE001
        rec, bounded = safe_record_lean_gap(
            job_ctx,
            f"invalid {JOB_ID} settings; using defaults: {type(exc).__name__}: {exc}",
            unit_id=unit_id,
            category="invalid_configuration",
            retryable=False,
        )
        gaps.append(rec.as_dict())
        messages.append(bounded)
        return LeanFormalizationSettings(), gaps, messages


def _load_resolved_config(run_root: Path) -> Mapping[str, Any] | None:
    resolved_path = Path(run_root) / "data" / "configuration" / "resolved.json"
    if not resolved_path.is_file():
        return None
    try:
        doc = json.loads(resolved_path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, Mapping) else None
    except (OSError, ValueError):
        return None


def _is_safe_regular_file(path: Path, *, resolved_target_root: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    try:
        return path.resolve().is_relative_to(resolved_target_root)
    except OSError:
        return False


def _parse_lakefile_metadata(
    lake_dir: Path,
    *,
    resolved_target_root: Path,
) -> tuple[str | None, list[str], list[str], str | None]:
    """Return ``(package_name, default_targets, roots, error_message)``."""
    toml_file = lake_dir / "lakefile.toml"
    lean_file = lake_dir / "lakefile.lean"

    if _is_safe_regular_file(toml_file, resolved_target_root=resolved_target_root):
        try:
            raw_text = toml_file.read_text(encoding="utf-8")
            doc = tomllib.loads(raw_text)
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            return None, [], [], f"failed to parse lakefile.toml: {type(exc).__name__}: {exc}"

        raw_name = doc.get("name")
        pkg_name = str(raw_name).strip()[:200] if isinstance(raw_name, str) and raw_name.strip() else None
        raw_defaults = doc.get("defaultTargets")
        default_targets = (
            [str(item).strip()[:200] for item in raw_defaults if isinstance(item, str) and item.strip()]
            if isinstance(raw_defaults, list)
            else []
        )
        roots: list[str] = []
        raw_libs = doc.get("lean_lib")
        if isinstance(raw_libs, list):
            for lib in raw_libs:
                if not isinstance(lib, Mapping):
                    continue
                lib_roots = lib.get("roots")
                if isinstance(lib_roots, list) and lib_roots:
                    for root in lib_roots:
                        if isinstance(root, str) and root.strip():
                            clean = root.strip()[:200]
                            if clean not in roots and len(roots) < 512:
                                roots.append(clean)
                elif isinstance(lib.get("name"), str) and str(lib["name"]).strip():
                    clean = str(lib["name"]).strip()[:200]
                    if clean not in roots and len(roots) < 512:
                        roots.append(clean)
        return pkg_name, default_targets[:128], roots, None

    if _is_safe_regular_file(lean_file, resolved_target_root=resolved_target_root):
        try:
            text = lean_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return None, [], [], f"failed to read lakefile.lean: {type(exc).__name__}: {exc}"
        pkg_match = _LAKE_LEAN_PKG_RE.search(text)
        pkg_name = pkg_match.group(1).strip()[:200] if pkg_match is not None else None
        libs = [m.group(1).strip()[:200] for m in _LAKE_LEAN_LIB_RE.finditer(text) if m.group(1).strip()]
        roots = list(dict.fromkeys(libs))[:512]
        if not roots:
            roots = sorted(
                p.stem[:200]
                for p in lake_dir.glob("*.lean")
                if p.name != "lakefile.lean" and _is_safe_regular_file(p, resolved_target_root=resolved_target_root)
            )[:512]
        return pkg_name, libs[:128], roots, None

    return None, [], [], "neither lakefile.toml nor lakefile.lean is a safe regular file"


def _build_degraded_summary_document(
    run_id: str,
    gaps: list[str],
    *,
    formalization_present: bool = False,
    formalization_root: str | None = None,
    lake_package_dir: str | None = None,
) -> dict[str, Any]:
    bounded_gaps = [str(g)[:512] for g in gaps[:256]]
    return {
        "schema": LEAN_FORMALIZATION_SUMMARY_SCHEMA,
        "run_id": str(run_id)[:200] or "unknown-run",
        "status": LeanFormalizationStatus.DEGRADED.value,
        "formalization_present": bool(formalization_present),
        "formalization_root": formalization_root[:512] if isinstance(formalization_root, str) else None,
        "lake_package_dir": lake_package_dir[:512] if isinstance(lake_package_dir, str) else None,
        "toolchain": None,
        "package_name": None,
        "roots": [],
        "excerpt_checks": {
            "script_present": False,
            "total": 0,
            "matched": 0,
            "mismatched": 0,
            "missing_files": 0,
        },
        "build_verified": False,
        "leanchecker_verified": False,
        "axiom_audit": {
            "checked": False,
            "passed": False,
            "forbidden_axioms_found": [],
            "declarations_audited": 0,
        },
        "negative_controls": [],
        "cache_published": False,
        "counts": {
            "modeled_files_count": 0,
            "excluded_files_count": 0,
            "unsupported_files_count": 0,
            "laws_count": 0,
            "gaps_count": len(bounded_gaps),
        },
        "gaps": bounded_gaps,
    }


def _collect_all_gap_messages(context: JobContext, unit_outputs: Mapping[str, Mapping[str, Any]]) -> list[str]:
    collected: list[str] = []

    def _add(msg: str) -> None:
        clean = str(msg).strip()[:512]
        if clean and clean not in collected:
            collected.append(clean)

    for out in unit_outputs.values():
        if not isinstance(out, Mapping):
            continue
        for msg in out.get("gap_messages") or ():
            if isinstance(msg, str):
                _add(msg)
        for item in out.get("gaps") or ():
            if isinstance(item, str):
                _add(item)
            elif isinstance(item, Mapping) and isinstance(item.get("reason"), str):
                _add(item["reason"])

    context.close_gap_streams()
    for gap in iter_instance_gaps(context.attempt_root):
        _add(gap.reason)
    return collected[:256]


def _ensure_fallback_artifacts_written(
    context: JobContext,
    repo_root: Path,
    reason: str,
) -> dict[str, Any]:
    cov_path = context.output_dir(LEAN_FORMALIZATION_COVERAGE) / COVERAGE_FILENAME
    if not cov_path.is_file():
        cov_doc = build_empty_coverage_document(context.run_id, status="degraded")
        context.write_json(LEAN_FORMALIZATION_COVERAGE, COVERAGE_FILENAME, cov_doc)

    try:
        gaps = _collect_all_gap_messages(context, {})
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception:  # noqa: BLE001
        gaps = []
    if reason and reason[:512] not in gaps:
        gaps.append(reason[:512])
    sum_doc = _build_degraded_summary_document(context.run_id, gaps[:256])
    context.write_json(LEAN_FORMALIZATION_SUMMARY, SUMMARY_FILENAME, sum_doc)
    return {
        "summary_status": LeanFormalizationStatus.DEGRADED.value,
        "formalization_present": False,
    }


def build_job(
    *,
    runner_factory: Callable[..., Any] | None = None,
    repository_root: Path | None = None,
) -> Job:
    """Construct ``job_lean_formalization`` with 3-layer non-halting fault containment."""

    def _make_runner(
        unit: UnitContext,
        settings: LeanFormalizationSettings,
        repo_root: Path,
    ) -> Any:
        if runner_factory is not None:
            sig = inspect.signature(runner_factory)
            pos_params = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            if has_varargs or len(pos_params) >= 3:
                return runner_factory(unit, settings, repo_root)
            if len(pos_params) == 2:
                return runner_factory(unit, settings)
            if len(pos_params) == 1:
                return runner_factory(unit)
            return runner_factory()
        return LeanContainerRunner(
            repository_root=repo_root,
            run_root=unit.job.run_root,
            resolved_config=_load_resolved_config(unit.job.run_root),
            tool_id=settings.tool_id,
            memory=settings.memory,
            memory_swap=settings.memory_swap,
            lean_num_threads=settings.lean_num_threads,
            lean_memory_mb=settings.lean_memory_mb,
            lean_max_heartbeats=settings.lean_max_heartbeats,
            executor_factory=fleet_or_local,
        )

    def _discover_handler(unit: UnitContext) -> Mapping[str, Any]:
        settings, gaps, gap_messages = _load_settings(unit.job, unit_id=unit.unit_id)
        if not settings.enabled:
            return {
                "formalization_present": False,
                "enabled": False,
                "formalization_root": None,
                "lake_package_dir": None,
                "lake_rel_in_form": None,
                "lakefile_valid": False,
                "toolchain": None,
                "package_name": None,
                "default_targets": [],
                "roots": [],
                "check_sources_present": False,
                "coverage_md_present": False,
                "components_md_present": False,
                "negative_controls": [],
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if gaps
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        target_root = unit.job.target_root
        if target_root is None or not target_root.exists() or not target_root.is_dir():
            return {
                "formalization_present": False,
                "enabled": True,
                "formalization_root": None,
                "lake_package_dir": None,
                "lake_rel_in_form": None,
                "lakefile_valid": False,
                "toolchain": None,
                "package_name": None,
                "default_targets": [],
                "roots": [],
                "check_sources_present": False,
                "coverage_md_present": False,
                "components_md_present": False,
                "negative_controls": [],
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if gaps
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        resolved_target = target_root.resolve()
        form_dir = target_root / settings.formalization_subdir
        try:
            form_st = form_dir.lstat()
        except FileNotFoundError:
            return {
                "formalization_present": False,
                "enabled": True,
                "formalization_root": None,
                "lake_package_dir": None,
                "lake_rel_in_form": None,
                "lakefile_valid": False,
                "toolchain": None,
                "package_name": None,
                "default_targets": [],
                "roots": [],
                "check_sources_present": False,
                "coverage_md_present": False,
                "components_md_present": False,
                "negative_controls": [],
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if gaps
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        if stat.S_ISLNK(form_st.st_mode) or not stat.S_ISDIR(form_st.st_mode) or not form_dir.resolve().is_relative_to(resolved_target):
            rec, bounded = safe_record_lean_gap(
                unit.job,
                f"formalization directory {settings.formalization_subdir!r} rejected: symlink or escapes target_root",
                unit_id=unit.unit_id,
                category="invalid_formalization_package",
                retryable=False,
            )
            gaps.append(rec.as_dict())
            gap_messages.append(bounded)
            return {
                "formalization_present": False,
                "enabled": True,
                "formalization_root": None,
                "lake_package_dir": None,
                "lake_rel_in_form": None,
                "lakefile_valid": False,
                "toolchain": None,
                "package_name": None,
                "default_targets": [],
                "roots": [],
                "check_sources_present": False,
                "coverage_md_present": False,
                "components_md_present": False,
                "negative_controls": [],
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
            }

        cand_sub = form_dir / settings.lake_subdir
        lake_dir: Path | None = None
        lake_rel_in_form = "."
        lake_pkg_rel = settings.formalization_subdir

        if (
            cand_sub.exists()
            and not cand_sub.is_symlink()
            and cand_sub.is_dir()
            and cand_sub.resolve().is_relative_to(resolved_target)
            and (
                _is_safe_regular_file(cand_sub / "lakefile.toml", resolved_target_root=resolved_target)
                or _is_safe_regular_file(cand_sub / "lakefile.lean", resolved_target_root=resolved_target)
            )
        ):
            lake_dir = cand_sub
            lake_rel_in_form = settings.lake_subdir
            lake_pkg_rel = f"{settings.formalization_subdir}/{settings.lake_subdir}"
        elif (
            _is_safe_regular_file(form_dir / "lakefile.toml", resolved_target_root=resolved_target)
            or _is_safe_regular_file(form_dir / "lakefile.lean", resolved_target_root=resolved_target)
        ):
            lake_dir = form_dir
            lake_rel_in_form = "."
            lake_pkg_rel = settings.formalization_subdir

        if lake_dir is None:
            return {
                "formalization_present": False,
                "enabled": True,
                "formalization_root": None,
                "lake_package_dir": None,
                "lake_rel_in_form": None,
                "lakefile_valid": False,
                "toolchain": None,
                "package_name": None,
                "default_targets": [],
                "roots": [],
                "check_sources_present": False,
                "coverage_md_present": False,
                "components_md_present": False,
                "negative_controls": [],
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if gaps
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        toolchain: str | None = None
        for tc_cand in (lake_dir / "lean-toolchain", form_dir / "lean-toolchain"):
            if _is_safe_regular_file(tc_cand, resolved_target_root=resolved_target):
                raw_tc = tc_cand.read_text(encoding="utf-8", errors="replace").strip()
                if raw_tc:
                    toolchain = raw_tc.splitlines()[0].strip()[:200]
                    break

        pkg_name, default_targets, roots, lake_err = _parse_lakefile_metadata(
            lake_dir, resolved_target_root=resolved_target
        )
        lakefile_valid = lake_err is None
        if lake_err is not None:
            rec, bounded = safe_record_lean_gap(
                unit.job,
                lake_err,
                unit_id=unit.unit_id,
                scope_id=lake_pkg_rel,
                category="invalid_lakefile",
                retryable=False,
            )
            gaps.append(rec.as_dict())
            gap_messages.append(bounded)

        check_sources_present = _is_safe_regular_file(
            form_dir / "check-sources.sh", resolved_target_root=resolved_target
        )
        coverage_md_present = _is_safe_regular_file(
            form_dir / "coverage.md", resolved_target_root=resolved_target
        )
        components_md_present = _is_safe_regular_file(
            form_dir / "components.md", resolved_target_root=resolved_target
        )

        neg_controls: list[str] = []
        ce_dir = form_dir / "counterexamples"
        if ce_dir.exists() or ce_dir.is_symlink():
            if ce_dir.is_symlink() or not ce_dir.is_dir() or not ce_dir.resolve().is_relative_to(resolved_target):
                rec, bounded = safe_record_lean_gap(
                    unit.job,
                    f"counterexamples directory rejected under {settings.formalization_subdir}: symlink or path escape",
                    unit_id=unit.unit_id,
                    category="invalid_formalization_package",
                    retryable=False,
                )
                gaps.append(rec.as_dict())
                gap_messages.append(bounded)
            else:
                candidates = sorted(
                    (p for p in ce_dir.iterdir() if p.name.endswith(".lean")),
                    key=lambda p: p.name,
                )
                for cand in candidates:
                    rel_neg = f"{settings.formalization_subdir}/counterexamples/{cand.name}"
                    if not _is_safe_regular_file(cand, resolved_target_root=resolved_target):
                        rec, bounded = safe_record_lean_gap(
                            unit.job,
                            f"negative control rejected (symlink or non-regular file): {rel_neg}",
                            unit_id=unit.unit_id,
                            scope_id=rel_neg,
                            category="invalid_formalization_package",
                            retryable=False,
                        )
                        gaps.append(rec.as_dict())
                        gap_messages.append(bounded)
                        continue
                    if len(neg_controls) >= settings.max_negative_controls:
                        rec, bounded = safe_record_lean_gap(
                            unit.job,
                            f"counterexamples exceeded max_negative_controls={settings.max_negative_controls}",
                            unit_id=unit.unit_id,
                            category="bound_exceeded",
                            retryable=False,
                        )
                        gaps.append(rec.as_dict())
                        gap_messages.append(bounded)
                        break
                    neg_controls.append(rel_neg[:512])

        return {
            "formalization_present": True,
            "enabled": True,
            "formalization_root": settings.formalization_subdir[:512],
            "lake_package_dir": lake_pkg_rel[:512],
            "lake_rel_in_form": lake_rel_in_form,
            "lakefile_valid": lakefile_valid,
            "toolchain": toolchain,
            "package_name": pkg_name,
            "default_targets": default_targets,
            "roots": roots,
            "check_sources_present": check_sources_present,
            "coverage_md_present": coverage_md_present,
            "components_md_present": components_md_present,
            "negative_controls": neg_controls,
            "gaps": gaps,
            "gap_messages": gap_messages,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def _discover_fallback(_unit: UnitContext, reason: str) -> Mapping[str, Any]:
        return {
            "formalization_present": False,
            "enabled": True,
            "degraded_fault": True,
            "formalization_root": None,
            "lake_package_dir": None,
            "lake_rel_in_form": None,
            "lakefile_valid": False,
            "toolchain": None,
            "package_name": None,
            "default_targets": [],
            "roots": [],
            "check_sources_present": False,
            "coverage_md_present": False,
            "components_md_present": False,
            "negative_controls": [],
            "gap_messages": [reason],
        }

    def _verify_handler(unit: UnitContext) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, unit.job.repository_root)
        settings, gaps, gap_messages = _load_settings(unit.job, unit_id=unit.unit_id)
        disc = unit.output("discover.formalization_package")
        formalization_present = bool(disc.get("formalization_present"))
        disc_degraded = bool(disc.get("degraded_fault")) or bool(disc.get("gaps"))

        if not formalization_present or unit.job.target_root is None:
            cov_status = "degraded" if (disc_degraded or gaps) else "not_applicable"
            cov_doc = build_empty_coverage_document(unit.job.run_id, status=cov_status)
            unit.job.write_json(LEAN_FORMALIZATION_COVERAGE, COVERAGE_FILENAME, cov_doc)
            return {
                "excerpt_checks": {
                    "script_present": False,
                    "total": 0,
                    "matched": 0,
                    "mismatched": 0,
                    "missing_files": 0,
                },
                "counts": {
                    "modeled_files_count": 0,
                    "excluded_files_count": 0,
                    "unsupported_files_count": 0,
                    "laws_count": 0,
                },
                "coverage_status": cov_status,
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if (disc_degraded or gaps)
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        target_root = unit.job.target_root
        resolved_target = target_root.resolve()
        form_dir = target_root / settings.formalization_subdir
        script_path = form_dir / "check-sources.sh"

        excerpts: ExcerptVerificationSummary = verify_source_excerpts(
            target_root,
            script_path,
            max_files=settings.max_source_excerpt_files,
        )
        for parse_err in excerpts.parse_errors:
            rec, bounded = safe_record_lean_gap(
                unit.job,
                f"excerpt_digest_mismatch: {parse_err}",
                unit_id=unit.unit_id,
                category="excerpt_digest_mismatch",
                retryable=False,
            )
            gaps.append(rec.as_dict())
            gap_messages.append(bounded)

        for item in excerpts.results:
            if not item.matched:
                detail = (
                    f"missing file {item.rel_path}"
                    if item.missing_file
                    else (
                        f"rejected path {item.rel_path} ({item.error})"
                        if item.rejected_path
                        else f"digest mismatch on {item.rel_path}: expected {item.expected_sha256[:12]}..., got {(item.observed_sha256 or 'none')[:12]}..."
                    )
                )
                rec, bounded = safe_record_lean_gap(
                    unit.job,
                    f"excerpt_digest_mismatch: {detail}",
                    unit_id=unit.unit_id,
                    scope_id=item.rel_path,
                    category="excerpt_digest_mismatch",
                    retryable=False,
                )
                gaps.append(rec.as_dict())
                gap_messages.append(bounded)

        cov_path = form_dir / "coverage.md"
        comp_path = form_dir / "components.md"
        cov_md = (
            cov_path.read_text(encoding="utf-8", errors="replace")
            if _is_safe_regular_file(cov_path, resolved_target_root=resolved_target)
            else None
        )
        comp_md = (
            comp_path.read_text(encoding="utf-8", errors="replace")
            if _is_safe_regular_file(comp_path, resolved_target_root=resolved_target)
            else None
        )
        lake_rel = str(disc.get("lake_rel_in_form") or ".")
        lake_dir = form_dir if lake_rel in {"", "."} else (form_dir / lake_rel)

        cov_doc = parse_formalization_coverage(
            run_id=unit.job.run_id,
            coverage_markdown=cov_md,
            components_markdown=comp_md,
            excerpts=excerpts,
            target_root=target_root,
            lake_dir=lake_dir,
            roots=tuple(disc.get("roots") or ()),
        )
        val_errors = validate_lean_document(COVERAGE_SCHEMA_FILE, cov_doc, repo_root)
        if val_errors:
            rec, bounded = safe_record_lean_gap(
                unit.job,
                f"coverage schema validation degraded: {'; '.join(val_errors[:3])}",
                unit_id=unit.unit_id,
                category="schema_validation",
                retryable=False,
            )
            gaps.append(rec.as_dict())
            gap_messages.append(bounded)
            cov_doc = build_empty_coverage_document(unit.job.run_id, status="degraded")

        unit.job.write_json(LEAN_FORMALIZATION_COVERAGE, COVERAGE_FILENAME, cov_doc)

        files_list = cov_doc.get("files") or ()
        modeled_count = sum(
            1 for f in files_list if f.get("coverage_status") == LeanFileCoverageStatus.PARTIAL.value
        )
        excluded_count = sum(
            1 for f in files_list if f.get("coverage_status") == LeanFileCoverageStatus.EXCLUDED.value
        )
        unsupported_count = sum(
            1 for f in files_list if f.get("coverage_status") == LeanFileCoverageStatus.UNSUPPORTED.value
        )
        laws_count = len(cov_doc.get("laws") or ())

        return {
            "excerpt_checks": {
                "script_present": excerpts.script_present,
                "total": excerpts.total,
                "matched": excerpts.matched,
                "mismatched": excerpts.mismatched,
                "missing_files": excerpts.missing_files,
            },
            "counts": {
                "modeled_files_count": modeled_count,
                "excluded_files_count": excluded_count,
                "unsupported_files_count": unsupported_count,
                "laws_count": laws_count,
            },
            "coverage_status": cov_doc["status"],
            "gaps": gaps,
            "gap_messages": gap_messages,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def _verify_fallback(unit: UnitContext, reason: str) -> Mapping[str, Any]:
        cov_doc = build_empty_coverage_document(unit.job.run_id, status="degraded")
        unit.job.write_json(LEAN_FORMALIZATION_COVERAGE, COVERAGE_FILENAME, cov_doc)
        return {
            "degraded_fault": True,
            "excerpt_checks": {
                "script_present": False,
                "total": 0,
                "matched": 0,
                "mismatched": 0,
                "missing_files": 0,
            },
            "counts": {
                "modeled_files_count": 0,
                "excluded_files_count": 0,
                "unsupported_files_count": 0,
                "laws_count": 0,
            },
            "coverage_status": "degraded",
            "gap_messages": [reason],
        }

    def _build_handler(unit: UnitContext) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, unit.job.repository_root)
        settings, gaps, gap_messages = _load_settings(unit.job, unit_id=unit.unit_id)
        disc = unit.output("discover.formalization_package")
        formalization_present = bool(disc.get("formalization_present"))

        empty_audit = {
            "checked": False,
            "passed": False,
            "forbidden_axioms_found": [],
            "declarations_audited": 0,
        }
        if not formalization_present or unit.job.target_root is None:
            has_prior_fault = bool(disc.get("degraded_fault")) or bool(disc.get("gaps")) or bool(gaps)
            return {
                "build_verified": False,
                "leanchecker_verified": False,
                "axiom_audit": empty_audit,
                "negative_controls": [],
                "cache_published": False,
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": (
                    ProducerStatus.COMPLETED_WITH_GAPS.value
                    if has_prior_fault
                    else ProducerStatus.NOT_APPLICABLE.value
                ),
            }

        if not disc.get("lakefile_valid", True):
            return {
                "build_verified": False,
                "leanchecker_verified": False,
                "axiom_audit": empty_audit,
                "negative_controls": [],
                "cache_published": False,
                "gaps": gaps,
                "gap_messages": gap_messages,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
            }

        runner = _make_runner(unit, settings, repo_root)
        outcome = run_replay_and_audit(
            unit,
            runner=runner,
            settings=settings,
            target_root=unit.job.target_root,
            formalization_subdir=settings.formalization_subdir,
            lake_rel_in_form=str(disc.get("lake_rel_in_form") or "."),
            roots=tuple(disc.get("roots") or ()),
            negative_control_rel_paths=tuple(disc.get("negative_controls") or ()),
        )
        merged_gaps = [*gaps, *list(outcome.get("gaps") or ())]
        merged_msgs = [*gap_messages, *list(outcome.get("gap_messages") or ())]
        return {
            **outcome,
            "gaps": merged_gaps,
            "gap_messages": merged_msgs,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if merged_gaps or outcome.get("terminal_status") == ProducerStatus.COMPLETED_WITH_GAPS.value
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def _build_fallback(_unit: UnitContext, reason: str) -> Mapping[str, Any]:
        return {
            "degraded_fault": True,
            "build_verified": False,
            "leanchecker_verified": False,
            "axiom_audit": {
                "checked": False,
                "passed": False,
                "forbidden_axioms_found": [],
                "declarations_audited": 0,
            },
            "negative_controls": [],
            "cache_published": False,
            "gap_messages": [reason],
        }

    def _publish_handler(unit: UnitContext) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, unit.job.repository_root)
        settings, gaps, gap_messages = _load_settings(unit.job, unit_id=unit.unit_id)
        disc = unit.output("discover.formalization_package")
        ver = unit.output("verify.source_excerpts")
        bld = unit.output("build.replay_and_audit")

        formalization_present = bool(disc.get("formalization_present"))

        # Ensure lean-formalization-coverage.json exists on all paths
        cov_file = unit.job.output_dir(LEAN_FORMALIZATION_COVERAGE) / COVERAGE_FILENAME
        if not cov_file.is_file():
            fallback_cov_status = (
                "not_applicable"
                if (not formalization_present and not disc.get("degraded_fault") and not gaps)
                else "degraded"
            )
            unit.job.write_json(
                LEAN_FORMALIZATION_COVERAGE,
                COVERAGE_FILENAME,
                build_empty_coverage_document(unit.job.run_id, status=fallback_cov_status),
            )

        all_gap_msgs = _collect_all_gap_messages(
            unit.job,
            {
                "discover": disc,
                "verify": ver,
                "build": bld,
                "publish": {"gaps": gaps, "gap_messages": gap_messages},
            },
        )
        any_unit_degraded = any(
            bool(u.get("degraded_fault"))
            or u.get("terminal_status") == ProducerStatus.COMPLETED_WITH_GAPS.value
            for u in (disc, ver, bld)
        )
        has_gaps = bool(all_gap_msgs) or any_unit_degraded or bool(gaps)

        build_verified = bool(bld.get("build_verified"))
        leanchecker_verified = bool(bld.get("leanchecker_verified"))
        leanchecker_ok = (not settings.require_leanchecker) or leanchecker_verified
        axiom_audit = dict(
            bld.get("axiom_audit")
            or {
                "checked": False,
                "passed": False,
                "forbidden_axioms_found": [],
                "declarations_audited": 0,
            }
        )
        neg_controls = list(bld.get("negative_controls") or ())
        negatives_ok = all(bool(item.get("passed")) for item in neg_controls)
        excerpt_checks = dict(
            ver.get("excerpt_checks")
            or {
                "script_present": False,
                "total": 0,
                "matched": 0,
                "mismatched": 0,
                "missing_files": 0,
            }
        )
        excerpts_ok = (
            int(excerpt_checks.get("mismatched", 0)) == 0
            and int(excerpt_checks.get("missing_files", 0)) == 0
        )

        if not formalization_present and not has_gaps:
            summary_status = LeanFormalizationStatus.NOT_APPLICABLE.value
            terminal_status = ProducerStatus.NOT_APPLICABLE.value
        elif (
            formalization_present
            and not has_gaps
            and build_verified
            and leanchecker_ok
            and bool(axiom_audit.get("passed"))
            and negatives_ok
            and excerpts_ok
        ):
            summary_status = LeanFormalizationStatus.VERIFIED.value
            terminal_status = ProducerStatus.SUCCEEDED.value
        else:
            summary_status = LeanFormalizationStatus.DEGRADED.value
            terminal_status = ProducerStatus.COMPLETED_WITH_GAPS.value
            if not all_gap_msgs:
                rec, bounded = safe_record_lean_gap(
                    unit.job,
                    f"{JOB_ID} degraded without explicit gap detail",
                    unit_id=unit.unit_id,
                    category="degraded_verification",
                    retryable=False,
                )
                gaps.append(rec.as_dict())
                all_gap_msgs = [bounded]

        cache_published = bool(bld.get("cache_published")) and summary_status == LeanFormalizationStatus.VERIFIED.value
        ver_counts = dict(ver.get("counts") or {})

        summary_doc: dict[str, Any] = {
            "schema": LEAN_FORMALIZATION_SUMMARY_SCHEMA,
            "run_id": str(unit.job.run_id)[:200] or "unknown-run",
            "status": summary_status,
            "formalization_present": formalization_present,
            "formalization_root": (
                str(disc["formalization_root"])[:512]
                if formalization_present and disc.get("formalization_root")
                else None
            ),
            "lake_package_dir": (
                str(disc["lake_package_dir"])[:512]
                if formalization_present and disc.get("lake_package_dir")
                else None
            ),
            "toolchain": (
                str(disc["toolchain"])[:200]
                if disc.get("toolchain")
                else None
            ),
            "package_name": (
                str(disc["package_name"])[:200]
                if disc.get("package_name")
                else None
            ),
            "roots": [str(r)[:200] for r in (disc.get("roots") or ())[:512] if str(r).strip()],
            "excerpt_checks": {
                "script_present": bool(excerpt_checks.get("script_present")),
                "total": max(0, int(excerpt_checks.get("total", 0))),
                "matched": max(0, int(excerpt_checks.get("matched", 0))),
                "mismatched": max(0, int(excerpt_checks.get("mismatched", 0))),
                "missing_files": max(0, int(excerpt_checks.get("missing_files", 0))),
            },
            "build_verified": build_verified,
            "leanchecker_verified": leanchecker_verified,
            "axiom_audit": {
                "checked": bool(axiom_audit.get("checked")),
                "passed": bool(axiom_audit.get("passed")),
                "forbidden_axioms_found": [
                    str(ax)[:256] for ax in (axiom_audit.get("forbidden_axioms_found") or ())[:128]
                ],
                "declarations_audited": max(0, int(axiom_audit.get("declarations_audited", 0))),
            },
            "negative_controls": [
                {
                    "path": str(nc.get("path", "unknown"))[:512],
                    "passed": bool(nc.get("passed")),
                    "forbidden_axioms": [
                        str(ax)[:128] for ax in (nc.get("forbidden_axioms") or ())[:32]
                    ],
                }
                for nc in neg_controls[:128]
            ],
            "cache_published": cache_published,
            "counts": {
                "modeled_files_count": max(0, int(ver_counts.get("modeled_files_count", 0))),
                "excluded_files_count": max(0, int(ver_counts.get("excluded_files_count", 0))),
                "unsupported_files_count": max(0, int(ver_counts.get("unsupported_files_count", 0))),
                "laws_count": max(0, int(ver_counts.get("laws_count", 0))),
                "gaps_count": len(all_gap_msgs),
            },
            "gaps": [msg[:512] for msg in all_gap_msgs[:256]],
        }

        val_errors = validate_lean_document(SUMMARY_SCHEMA_FILE, summary_doc, repo_root)
        if val_errors:
            rec, bounded = safe_record_lean_gap(
                unit.job,
                f"summary schema validation degraded: {'; '.join(val_errors[:3])}",
                unit_id=unit.unit_id,
                category="schema_validation",
                retryable=False,
            )
            gaps.append(rec.as_dict())
            if bounded not in all_gap_msgs:
                all_gap_msgs.append(bounded)
            summary_doc = _build_degraded_summary_document(
                unit.job.run_id,
                all_gap_msgs,
                formalization_present=formalization_present,
                formalization_root=summary_doc["formalization_root"],
                lake_package_dir=summary_doc["lake_package_dir"],
            )
            terminal_status = ProducerStatus.COMPLETED_WITH_GAPS.value

        unit.job.write_json(LEAN_FORMALIZATION_SUMMARY, SUMMARY_FILENAME, summary_doc)
        return {
            "schema": LEAN_FORMALIZATION_JOB_SCHEMA,
            "summary_status": summary_doc["status"],
            "formalization_present": formalization_present,
            "cache_published": summary_doc["cache_published"],
            "modeled_files_count": summary_doc["counts"]["modeled_files_count"],
            "laws_count": summary_doc["counts"]["laws_count"],
            "gaps_count": summary_doc["counts"]["gaps_count"],
            "gaps": gaps,
            "gap_messages": all_gap_msgs,
            "terminal_status": terminal_status,
        }

    def _publish_fallback(unit: UnitContext, reason: str) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, unit.job.repository_root)
        extra = _ensure_fallback_artifacts_written(unit.job, repo_root, reason)
        return {
            "schema": LEAN_FORMALIZATION_JOB_SCHEMA,
            "degraded_fault": True,
            **extra,
            "cache_published": False,
            "gap_messages": [reason],
        }

    def _wrap_unit_resilient(
        unit_id: str,
        handler: Callable[[UnitContext], Mapping[str, Any]],
        *,
        fallback_factory: Callable[[UnitContext, str], Mapping[str, Any]],
    ) -> Callable[[UnitContext], Mapping[str, Any]]:
        def _guarded(unit: UnitContext) -> Mapping[str, Any]:
            try:
                return handler(unit)
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as exc:  # noqa: BLE001
                trace_file = unit.unit_root / "lean_fault_traceback.txt"
                try:
                    unit.unit_root.mkdir(parents=True, exist_ok=True)
                    trace_file.write_text(traceback.format_exc(), encoding="utf-8")
                except OSError:
                    pass
                rec, bounded = safe_record_lean_gap(
                    unit.job,
                    f"{unit.job.config.job_id}.{unit_id} degraded cleanly: {type(exc).__name__}: {exc}",
                    unit_id=unit_id,
                    category="execution_error",
                    retryable=False,
                )
                try:
                    fallback = dict(fallback_factory(unit, bounded))
                except (KeyboardInterrupt, SystemExit):
                    raise
                except Exception as inner_exc:  # noqa: BLE001
                    fallback = {
                        "degraded_fault": True,
                        "fault_reason": f"{bounded}; fallback error: {type(inner_exc).__name__}: {inner_exc}"[:480],
                    }
                existing_gaps = list(fallback.get("gaps") or ())
                existing_gaps.append(rec.as_dict())
                fallback["gaps"] = existing_gaps
                existing_msgs = list(fallback.get("gap_messages") or ())
                if bounded not in existing_msgs:
                    existing_msgs.append(bounded)
                fallback["gap_messages"] = existing_msgs
                fallback["terminal_status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
                return fallback

        def _salvage_resilient(
            unit: UnitContext,
            *,
            reason: str = "lean_unit_fault",
            gap_record: Mapping[str, Any] | None = None,
        ) -> Mapping[str, Any]:
            del gap_record
            rec, bounded = safe_record_lean_gap(
                unit.job,
                f"{unit.job.config.job_id}.{unit_id} degraded cleanly: {reason}",
                unit_id=unit_id,
                category="execution_error",
                retryable=False,
            )
            try:
                fallback = dict(fallback_factory(unit, bounded))
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as inner_exc:  # noqa: BLE001
                fallback = {
                    "degraded_fault": True,
                    "fault_reason": f"{bounded}; fallback error: {type(inner_exc).__name__}: {inner_exc}"[:480],
                }
            existing_gaps = list(fallback.get("gaps") or ())
            existing_gaps.append(rec.as_dict())
            fallback["gaps"] = existing_gaps
            existing_msgs = list(fallback.get("gap_messages") or ())
            if bounded not in existing_msgs:
                existing_msgs.append(bounded)
            fallback["gap_messages"] = existing_msgs
            fallback["terminal_status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
            return fallback

        wrapped = wrap_non_halting_unit(unit_id, _guarded, fallback_factory=fallback_factory)
        wrapped.salvage_degraded = _salvage_resilient  # type: ignore[attr-defined]
        return wrapped

    units = (
        Unit(
            "discover.formalization_package",
            _wrap_unit_resilient(
                "discover.formalization_package",
                _discover_handler,
                fallback_factory=_discover_fallback,
            ),
        ),
        Unit(
            "verify.source_excerpts",
            _wrap_unit_resilient(
                "verify.source_excerpts",
                _verify_handler,
                fallback_factory=_verify_fallback,
            ),
            dependencies=("discover.formalization_package",),
        ),
        Unit(
            "build.replay_and_audit",
            _wrap_unit_resilient(
                "build.replay_and_audit",
                _build_handler,
                fallback_factory=_build_fallback,
            ),
            dependencies=("discover.formalization_package", "verify.source_excerpts"),
        ),
        Unit(
            "acceptance.publish_handoff",
            _wrap_unit_resilient(
                "acceptance.publish_handoff",
                _publish_handler,
                fallback_factory=_publish_fallback,
            ),
            dependencies=(
                "discover.formalization_package",
                "verify.source_excerpts",
                "build.replay_and_audit",
            ),
        ),
    )
    executor = UnitExecutor(units)

    def _job_fallback_publish(context: JobContext, reason: str) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, context.repository_root)
        return _ensure_fallback_artifacts_written(context, repo_root, reason)

    def _guarded_job_execute(context: JobContext) -> Mapping[str, Any]:
        try:
            return executor.execute(context)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001
            rec, bounded = safe_record_lean_gap(
                context,
                f"{context.config.job_id} top-level fault degraded cleanly: {type(exc).__name__}: {exc}",
                unit_id="job.handler",
                category="execution_error",
                retryable=False,
            )
            extra = dict(_job_fallback_publish(context, bounded))
            return {
                "schema": LEAN_FORMALIZATION_JOB_SCHEMA,
                **extra,
                "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "gaps": [rec.as_dict()],
                "gap_messages": [bounded],
            }

    wrapped_handler = wrap_non_halting_job(
        LEAN_FORMALIZATION_JOB_SCHEMA,
        _guarded_job_execute,
        fallback_publish=_job_fallback_publish,
    )

    def _transform_result(context: JobContext, result: Mapping[str, Any]) -> Mapping[str, Any]:
        repo_root = _resolve_repo_root(repository_root, context.repository_root)
        sum_path = context.output_dir(LEAN_FORMALIZATION_SUMMARY) / SUMMARY_FILENAME
        cov_path = context.output_dir(LEAN_FORMALIZATION_COVERAGE) / COVERAGE_FILENAME
        if not sum_path.is_file() or not cov_path.is_file():
            _ensure_fallback_artifacts_written(
                context,
                repo_root,
                f"{JOB_ID} synthesized fallback artifacts during finalize",
            )

        outputs = result.get("outputs")
        pub = outputs.get("acceptance.publish_handoff") if isinstance(outputs, Mapping) else None
        context.close_gap_streams()
        has_recorded_gaps = any(True for _ in iter_instance_gaps(context.attempt_root))

        if has_recorded_gaps or result.get("status") == ProducerStatus.COMPLETED_WITH_GAPS.value:
            return {
                **result,
                "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
            }
        if (
            isinstance(pub, Mapping)
            and pub.get("terminal_status") == ProducerStatus.NOT_APPLICABLE.value
        ):
            return {
                **result,
                "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
            }
        return {
            **result,
            "terminal_status": ProducerStatus.SUCCEEDED.value,
        }

    return Job(
        job_id=JOB_ID,
        name="lean_formalization",
        handler=wrapped_handler,
        produces=PRODUCES,
        consumes=CONSUMES,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.CHECKOUT,
        strict_gaps=False,
        input_validators=(),
        output_validators=(),
        schema_identity=LEAN_FORMALIZATION_JOB_SCHEMA,
        units=units,
        result_transform=_transform_result,
    )
