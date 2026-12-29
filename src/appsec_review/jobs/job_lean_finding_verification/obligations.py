"""LLM mathematical obligation formulation with 3-attempt response remediation and syntax safety checks."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import json
from pathlib import Path
import re
import tomllib
from typing import Any

from appsec_review.config.limits import AUTO
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.guidance.fragments import CHARS_PER_TOKEN
from appsec_review.guidance.workers import publish_worker_guidance
from appsec_review.inference import (
    Infer,
    ModelOutputError,
    ModelRequest,
    ModelResult,
    ProviderError,
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    infer as default_infer,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from appsec_review.inference.errors import ModelTimeout
from appsec_review.inference.refusal_fallback import RefusalFallback, refusal_fallback_of, unanswered_refusal
from appsec_review.inference.request import plan_prompt
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.accepted_review import open_source_context_core
from appsec_review.jobs.artifacts import (
    LEAN_BUILD_CACHE,
    LEAN_FORMALIZATION_COVERAGE,
    LEAN_VERIFICATION_CELLS,
    REVIEW_INDEX_MANIFEST,
)
from appsec_review.lean import (
    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
    LeanFindingVerificationSettings,
    LeanFormalizationStatus,
    LeanObligationKind,
    LeanProofStrength,
    LeanVerdict,
    record_lean_gap,
    safe_item_call,
    validate_lean_document,
)
from appsec_review.observability.model_calls import call_model
from appsec_review.runtime import execution_safety as safety
from appsec_review.runtime.capacity import CapacityExecutor, slots_for
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, repository_root_of_run
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .candidates import CandidateFinding, run_relative_ref

WORKER_ID = "lean_obligation"
WORKER_ROLE = "lean_obligation_writer"
CELL_RECEIPT_SCHEMA = "appsec-review/lean-verification-receipt/1"

_LEAN_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_SLUG_CLEAN_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_IMPORT_LINE_RE = re.compile(r"^\s*import\s+\S+", re.MULTILINE)

# Deterministic pre-kernel unsafe / unsound Lean syntax patterns
_UNSAFE_LEAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("#eval", re.compile(r"#eval\b")),
    ("#reduce", re.compile(r"#reduce\b")),
    ("#print", re.compile(r"#print\b")),
    ("#check", re.compile(r"#check\b")),
    ("System.FilePath", re.compile(r"\bSystem\.FilePath\b")),
    ("System.Process", re.compile(r"\bSystem\.Process\b")),
    ("IO.", re.compile(r"\bIO\.[A-Za-z_]")),
    ("sorry", re.compile(r"\bsorry\b")),
    ("sorryAx", re.compile(r"\bsorryAx\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("axiom", re.compile(r"(?:^|\s)axiom\s+[A-Za-z_]")),
    ("Lean.ofReduceBool", re.compile(r"\bLean\.ofReduceBool\b")),
    ("Lean.trustCompiler", re.compile(r"\bLean\.trustCompiler\b")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("bv_decide", re.compile(r"\bbv_decide\b")),
    ("run_elab", re.compile(r"\brun_elab\b")),
    ("run_cmd", re.compile(r"\brun_cmd\b")),
)


class ObligationProposalRejected(ValueError):
    """Raised when a model proposal fails schema, relational, or Lean syntax validation."""

    def __init__(self, errors: Sequence[str]) -> None:
        self.errors = tuple(str(e) for e in errors if str(e).strip()) or ("invalid obligation proposal",)
        super().__init__("; ".join(self.errors))


def safe_claim_slug(index: int, claim_id: str) -> str:
    cleaned = _SLUG_CLEAN_RE.sub("_", str(claim_id).strip()).strip("._-") or "claim"
    return f"{index:04d}_{cleaned[:80]}"


def strip_lean_comments(source: str) -> str:
    """Remove ``--`` line comments and non-nested ``/- ... -/`` block comments before token scanning."""
    no_blocks = re.sub(r"/-.*?-/", " ", source, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_blocks)


def find_unsafe_lean_constructs(lean_source: str, *, obligation_kind: str) -> list[str]:
    """Return deterministic rejection error strings for forbidden Lean syntax/tactics."""
    del obligation_kind
    code_only = strip_lean_comments(lean_source)
    violations: list[str] = []
    if _IMPORT_LINE_RE.search(code_only):
        violations.append(
            "lean_source must not contain `import` lines; declare module imports in `lean_imports`."
        )
    for label, pattern in _UNSAFE_LEAN_PATTERNS:
        if pattern.search(code_only):
            violations.append(f"lean_source contains forbidden construct `{label}`.")
    return violations


def validate_obligation_proposal(
    proposal: Any,
    *,
    repository_root: Path,
    available_modules: frozenset[str],
    max_lean_module_bytes: int,
) -> dict[str, Any]:
    """Validate `appsec-review/lean-obligation-proposal/1` schema, relational invariants, and Lean safety."""
    if not isinstance(proposal, Mapping):
        raise ObligationProposalRejected(["response proposal must be a JSON object"])

    schema_errors = validate_lean_document(
        "lean-obligation-proposal.schema.json",
        proposal,
        repository_root,
    )
    if schema_errors:
        raise ObligationProposalRejected(schema_errors)

    errors: list[str] = []
    disp = str(proposal["disposition"])
    kind = str(proposal["obligation_kind"])
    decl_name = proposal["declaration_name"]
    lean_src = proposal["lean_source"]
    lean_imports = list(proposal["lean_imports"])
    witness_bindings = list(proposal["witness_bindings"])

    if disp == "formulated":
        if kind not in {
            LeanObligationKind.COUNTEREXAMPLE_WITNESS.value,
            LeanObligationKind.SAFETY_THEOREM.value,
        }:
            errors.append(
                f"obligation_kind must be 'counterexample_witness' or 'safety_theorem' when disposition == 'formulated', got {kind!r}"
            )
        if not isinstance(decl_name, str) or not _LEAN_IDENT_RE.fullmatch(decl_name):
            errors.append("declaration_name must be a non-null valid Lean identifier when disposition == 'formulated'")
        if not isinstance(lean_src, str) or not lean_src.strip():
            errors.append("lean_source must be a non-empty Lean 4 declaration when disposition == 'formulated'")
        else:
            encoded_len = len(lean_src.encode("utf-8"))
            if encoded_len > max_lean_module_bytes:
                errors.append(
                    f"lean_source ({encoded_len} bytes) exceeds max_lean_module_bytes ({max_lean_module_bytes})"
                )
            errors.extend(find_unsafe_lean_constructs(lean_src, obligation_kind=kind))
            if isinstance(decl_name, str) and decl_name:
                short_name = decl_name.rsplit(".", 1)[-1]
                if not re.search(rf"\b{re.escape(short_name)}\b", strip_lean_comments(lean_src)):
                    errors.append(
                        f"lean_source does not declare `{decl_name}`"
                    )
        if available_modules:
            allowed_prefixes = ("Init", "Std", "Lean", "Mathlib", "Batteries")
            bad_imports = [
                imp
                for imp in lean_imports
                if imp not in available_modules
                and not any(imp == pfx or imp.startswith(f"{pfx}.") for pfx in allowed_prefixes)
            ]
            if bad_imports:
                errors.append(
                    f"lean_imports references unknown module(s) {bad_imports}; available modules: {sorted(available_modules)[:24]}"
                )
    else:
        if kind != LeanObligationKind.NONE.value:
            errors.append(
                f"obligation_kind must be 'none' when disposition == {disp!r}, got {kind!r}"
            )
        if decl_name is not None:
            errors.append(f"declaration_name must be null when disposition == {disp!r}")
        if lean_src is not None:
            errors.append(f"lean_source must be null when disposition == {disp!r}")
        if witness_bindings:
            errors.append(f"witness_bindings must be [] when disposition == {disp!r}")

    if errors:
        raise ObligationProposalRejected(errors)
    return dict(proposal)


def locate_lake_package_root(cache_dir: Path) -> Path | None:
    """Locate the Lake package root directory containing `lakefile.lean` or `lakefile.toml`."""
    resolved = Path(cache_dir).resolve()
    if not resolved.is_dir():
        return None
    for marker in ("lakefile.lean", "lakefile.toml"):
        if (resolved / marker).is_file():
            return resolved
    for candidate in sorted(resolved.rglob("lakefile.*")):
        if not candidate.is_file():
            continue
        if ".lake" in candidate.parts:
            continue
        if candidate.name in {"lakefile.lean", "lakefile.toml"}:
            return candidate.parent
    return None


_NON_LIBRARY_LEAN_DIRS = frozenset({
    ".lake",
    "build",
    "counterexamples",
    "examples",
    "scripts",
    "test",
    "tests",
})
_SPEC_DECL_RE = re.compile(
    r"(?:^|\n)\s*(?:private\s+|protected\s+|noncomputable\s+)*(?:def|abbrev|theorem|lemma|structure|inductive|class|opaque)\s+[A-Za-z_]"
)


def _declared_lake_roots(lake_root: Path) -> tuple[frozenset[str], Path]:
    """Return ``(declared_root_prefixes, src_base_dir)`` from ``lakefile.toml`` or ``lakefile.lean``."""
    roots: set[str] = set()
    src_base = lake_root
    toml_path = lake_root / "lakefile.toml"
    if toml_path.is_file():
        try:
            doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            doc = {}
        if isinstance(doc, Mapping):
            raw_src = doc.get("srcDir")
            if isinstance(raw_src, str) and raw_src.strip():
                cand_src = (lake_root / raw_src.strip()).resolve()
                if cand_src.is_dir() and lake_root in (cand_src, *cand_src.parents):
                    src_base = cand_src
            libs = doc.get("lean_lib")
            if isinstance(libs, Sequence) and not isinstance(libs, (str, bytes)):
                for lib in libs:
                    if not isinstance(lib, Mapping):
                        continue
                    lib_roots = lib.get("roots")
                    if isinstance(lib_roots, Sequence) and not isinstance(lib_roots, (str, bytes)):
                        for r in lib_roots:
                            if isinstance(r, str) and _LEAN_IDENT_RE.fullmatch(r.strip()):
                                roots.add(r.strip())
                    elif isinstance(lib.get("name"), str) and _LEAN_IDENT_RE.fullmatch(lib["name"].strip()):
                        roots.add(lib["name"].strip())
    return frozenset(roots), src_base


def discover_lean_modules(
    lake_root: Path | None,
    *,
    max_module_bytes: int,
) -> dict[str, str]:
    """Return `{module_name: source_text}` for Lake-importable `.lean` library modules inside `lake_root`."""
    if lake_root is None or not lake_root.is_dir():
        return {}
    resolved_root = lake_root.resolve()
    declared_roots, src_base = _declared_lake_roots(resolved_root)
    modules: dict[str, str] = {}
    for path in sorted(src_base.rglob("*.lean")):
        if not path.is_file():
            continue
        rel = path.relative_to(src_base)
        if (
            any(part in _NON_LIBRARY_LEAN_DIRS or part.startswith(".") for part in rel.parts[:-1])
            or path.name in {"lakefile.lean"}
            or path.name.startswith("_Appsec")
        ):
            continue
        mod_name = ".".join((*rel.parts[:-1], rel.stem))
        if not _LEAN_IDENT_RE.fullmatch(mod_name):
            continue
        if declared_roots and not any(
            mod_name == root_pfx or mod_name.startswith(f"{root_pfx}.")
            for root_pfx in declared_roots
        ):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        text = raw[:max_module_bytes].decode("utf-8", errors="replace")
        modules[mod_name] = text
    return modules


def _extract_valid_ranges(raw_ranges: Any) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not isinstance(raw_ranges, Sequence) or isinstance(raw_ranges, (str, bytes)):
        return out
    for item in raw_ranges:
        if isinstance(item, Sequence) and not isinstance(item, (str, bytes)) and len(item) == 2:
            try:
                s_val, e_val = int(item[0]), int(item[1])
            except (TypeError, ValueError):
                continue
            if s_val >= 1 and e_val >= s_val:
                out.append((s_val, e_val))
    return out


def slice_bounded_source_windows(
    lines: Sequence[str],
    *,
    path: str,
    line_spans: Sequence[Sequence[int]] = (),
    modeled_line_ranges: Sequence[Sequence[int]] = (),
    max_excerpt_lines: int = 240,
    context_lines: int | None = None,
    candidate_context_lines: int = 15,
    modeled_context_lines: int = 5,
) -> list[dict[str, Any]]:
    """Slice 1-based source excerpt windows covering ``modeled_line_ranges`` union ``line_spans``."""
    total_lines = len(lines)
    if total_lines == 0 or max_excerpt_lines < 1:
        return []

    eff_cand_ctx = context_lines if context_lines is not None else candidate_context_lines
    eff_mod_ctx = context_lines if context_lines is not None else modeled_context_lines

    cand_ranges = [
        (max(1, min(s, total_lines)), max(1, min(e, total_lines)))
        for s, e in _extract_valid_ranges(line_spans)
        if s <= total_lines
    ]
    mod_ranges = [
        (max(1, min(s, total_lines)), max(1, min(e, total_lines)))
        for s, e in _extract_valid_ranges(modeled_line_ranges)
        if s <= total_lines
    ]

    if not cand_ranges and not mod_ranges:
        end_line = min(total_lines, max_excerpt_lines)
        return [
            {
                "path": path,
                "start_line": 1,
                "end_line": end_line,
                "excerpt": "\n".join(
                    f"{line_no}: {lines[line_no - 1]}"
                    for line_no in range(1, end_line + 1)
                ),
            }
        ]

    selected: set[int] = set()
    for s_val, e_val in sorted(set(cand_ranges), key=lambda pair: (pair[1] - pair[0], pair[0])):
        for line_no in range(s_val, e_val + 1):
            if len(selected) >= max_excerpt_lines:
                break
            selected.add(line_no)
        if len(selected) >= max_excerpt_lines:
            break

    if len(selected) < max_excerpt_lines:
        for s_val, e_val in sorted(set(mod_ranges), key=lambda pair: (pair[1] - pair[0], pair[0])):
            for line_no in range(s_val, e_val + 1):
                if len(selected) >= max_excerpt_lines:
                    break
                selected.add(line_no)
            if len(selected) >= max_excerpt_lines:
                break

    cand_unique = sorted(set(cand_ranges))
    mod_unique = [r for r in sorted(set(mod_ranges)) if r not in set(cand_ranges)]
    max_dist = max(max(0, eff_cand_ctx), max(0, eff_mod_ctx))
    for dist in range(1, max_dist + 1):
        if len(selected) >= max_excerpt_lines:
            break
        if dist <= eff_cand_ctx:
            for s_val, e_val in cand_unique:
                before = s_val - dist
                if before >= 1 and len(selected) < max_excerpt_lines:
                    selected.add(before)
                after = e_val + dist
                if after <= total_lines and len(selected) < max_excerpt_lines:
                    selected.add(after)
                if len(selected) >= max_excerpt_lines:
                    break
        if len(selected) >= max_excerpt_lines:
            break
        if dist <= eff_mod_ctx:
            for s_val, e_val in mod_unique:
                before = s_val - dist
                if before >= 1 and len(selected) < max_excerpt_lines:
                    selected.add(before)
                after = e_val + dist
                if after <= total_lines and len(selected) < max_excerpt_lines:
                    selected.add(after)
                if len(selected) >= max_excerpt_lines:
                    break

    if not selected:
        return []

    sorted_lines = sorted(selected)
    windows: list[tuple[int, int]] = []
    w_start = sorted_lines[0]
    w_end = sorted_lines[0]
    for line_no in sorted_lines[1:]:
        if line_no == w_end + 1:
            w_end = line_no
        else:
            windows.append((w_start, w_end))
            w_start = w_end = line_no
    windows.append((w_start, w_end))

    return [
        {
            "path": path,
            "start_line": s_line,
            "end_line": e_line,
            "excerpt": "\n".join(
                f"{line_no}: {lines[line_no - 1]}"
                for line_no in range(s_line, e_line + 1)
            ),
        }
        for s_line, e_line in windows
    ]


def _read_source_lines_by_path(
    job_ctx: JobContext,
    wanted_paths: Sequence[str],
) -> dict[str, list[str]]:
    if not wanted_paths:
        return {}

    manifest_arg: Mapping[str, Any] | Path | None = None
    if job_ctx.input_manifest_path is not None and job_ctx.input_manifest_path.is_file():
        manifest_arg = job_ctx.input_manifest_path
    else:
        try:
            idx_inputs = job_ctx.inputs(REVIEW_INDEX_MANIFEST)
        except FileNotFoundError:
            idx_inputs = []
        if idx_inputs:
            manifest_arg = idx_inputs[0].path
    if manifest_arg is None:
        return {}

    lines_by_path: dict[str, list[str]] = {}
    core = None
    try:
        core = open_source_context_core(job_ctx.run_root, manifest_arg,
                                        limits=retrieval_limits(job_ctx))
        fallback_target_roots: list[Path] = []
        raw_troot = getattr(core, "target_root", None)
        if isinstance(raw_troot, Path) and not raw_troot.is_dir():
            tname = raw_troot.name
            for cand_troot in (
                getattr(job_ctx, "target_root", None),
                Path(job_ctx.repository_root) / "targets" / tname if getattr(job_ctx, "repository_root", None) else None,
                repository_root_of_run(Path(job_ctx.run_root).resolve()) / "targets" / tname,
            ):
                if isinstance(cand_troot, Path) and cand_troot.is_dir():
                    resolved_ct = cand_troot.resolve()
                    if resolved_ct not in fallback_target_roots:
                        fallback_target_roots.append(resolved_ct)

        for path in wanted_paths:
            try:
                found = core.find(kind="source_file", path=path, indexes=("source",), limit=1)
                rows = found.get("results") if isinstance(found, Mapping) else None
                if not rows or not isinstance(rows[0], Mapping):
                    continue
                src_id = str(rows[0].get("identity") or "")
                if not src_id:
                    continue
                ex_resp = core.read_excerpt(identity=src_id, context_lines=0)
                ex_rows = ex_resp.get("results") if isinstance(ex_resp, Mapping) else None
                full_text = (
                    str(ex_rows[0].get("excerpt") or "")
                    if ex_rows and isinstance(ex_rows[0], Mapping)
                    else ""
                )
                if not full_text and fallback_target_roots:
                    loc = rows[0].get("location")
                    expected_sha = str(loc.get("file_sha256") or "") if isinstance(loc, Mapping) else ""
                    if len(expected_sha) == 64:
                        import hashlib

                        for fb_root in fallback_target_roots:
                            cand_file = fb_root.joinpath(*path.split("/"))
                            try:
                                if not cand_file.is_file() or cand_file.is_symlink():
                                    continue
                                if not cand_file.resolve().is_relative_to(fb_root):
                                    continue
                                raw_b = cand_file.read_bytes()
                            except OSError:
                                continue
                            if hashlib.sha256(raw_b).hexdigest() == expected_sha:
                                full_text = raw_b.decode("utf-8", errors="replace")
                                break
                if not full_text:
                    continue
                lines_by_path[path] = full_text.splitlines()
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        return lines_by_path
    finally:
        if core is not None and callable(getattr(core, "close", None)):
            try:
                core.close()
            except Exception:  # noqa: BLE001
                pass
    return lines_by_path


def fit_source_excerpts(
    request: ModelRequest,
    excerpts_by_file: Sequence[Sequence[Mapping[str, Any]]],
) -> tuple[ModelRequest, str | None]:
    """Leave out whole files' excerpts, last ones first, when the request is over the model's input room.

    The first file always stays. The prompt and the returned gap both name how many files are missing.
    """
    room = request.max_input_tokens * CHARS_PER_TOKEN
    files = len(excerpts_by_file)

    def size(candidate: ModelRequest) -> int:
        return len(json.dumps(plan_prompt(candidate), sort_keys=True))

    def with_excerpts(excerpts: list[Mapping[str, Any]], left_out: int) -> ModelRequest:
        return replace(request, summary={
            **request.summary,
            "source_excerpts": excerpts,
            "source_excerpts_left_out": f"{left_out} of the {files} affected source files had no room here",
        })

    if files < 2 or size(request) <= room:
        return request, None
    kept = list(excerpts_by_file[0])
    used = size(with_excerpts(kept, files))
    left_out = 0
    for excerpts in excerpts_by_file[1:]:
        cost = sum(len(json.dumps(excerpt, sort_keys=True)) + 2 for excerpt in excerpts)
        if used + cost > room:
            left_out += 1
            continue
        used += cost
        kept.extend(excerpts)
    return with_excerpts(kept, left_out), (
        f"{left_out} of the {files} affected source files did not fit the prompt (max_input_tokens)"
    )


def _read_bounded_source_excerpts(
    job_ctx: JobContext,
    candidates: Sequence[CandidateFinding],
    *,
    max_excerpt_lines: int,
    coverage_by_path: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    wanted_paths = sorted({path for cand in candidates if cand.modeled for path in cand.affected_files})
    lines_by_path = _read_source_lines_by_path(job_ctx, wanted_paths)
    if not lines_by_path:
        return {}

    spans_needed: dict[str, list[tuple[int, int]]] = {}
    for cand in candidates:
        if not cand.modeled:
            continue
        for path in cand.affected_files:
            c_spans = cand.line_spans.get(path) or ()
            if c_spans:
                spans_needed.setdefault(path, []).extend((int(s), int(e)) for s, e in c_spans)
            else:
                spans_needed.setdefault(path, [])

    excerpts_by_path: dict[str, list[dict[str, Any]]] = {}
    cov_map = coverage_by_path or {}
    for path, lines in sorted(lines_by_path.items()):
        mod_ranges = (cov_map.get(path) or {}).get("modeled_line_ranges") or ()
        excerpts_by_path[path] = slice_bounded_source_windows(
            lines,
            path=path,
            line_spans=spans_needed.get(path) or (),
            modeled_line_ranges=mod_ranges,
            max_excerpt_lines=max_excerpt_lines,
        )
    return excerpts_by_path


def _select_modules_for_candidate(
    cand: CandidateFinding,
    all_modules: Mapping[str, str],
    *,
    max_lean_module_bytes: int,
) -> dict[str, str]:
    selected: dict[str, str] = {}
    used_bytes = 0
    cand_mod_set = set(cand.lean_modules)
    other_spec_mods = [
        m
        for m in sorted(all_modules)
        if m not in cand_mod_set and _SPEC_DECL_RE.search(strip_lean_comments(all_modules[m]))
    ]
    other_audit_mods = [
        m for m in sorted(all_modules) if m not in cand_mod_set and m not in set(other_spec_mods)
    ]
    ordered_names = [
        *(m for m in cand.lean_modules if m in all_modules),
        *other_spec_mods,
        *other_audit_mods,
    ]
    for mod_name in ordered_names:
        text = all_modules[mod_name]
        b_len = len(text.encode("utf-8"))
        if selected and used_bytes + b_len > max_lean_module_bytes * 3:
            continue
        selected[mod_name] = text
        used_bytes += b_len
        if len(selected) >= 24:
            break
    return selected


def measured(infer: Infer, unit: UnitContext) -> Infer:
    """Every call, also one to a fallback model, in the telemetry of the run."""
    def call(request: Any, *, timeout_seconds: int) -> ModelResult:
        job = unit.job
        return call_model(
            infer, request, timeout_seconds=timeout_seconds, run_root=Path(job.run_root), run_id=job.run_id,
            job_id=job.config.job_id, attempt_id=job.attempt_id, step_id=unit.step_id, task_id=unit.task_id,
            retry_count=getattr(request, "remediation_attempt", 0),
        )
    return call


def formulate_obligations_unit(
    unit: UnitContext,
    settings: LeanFindingVerificationSettings,
    *,
    infer: Infer | None,
    use_default_infer: bool,
    repository_root: Path,
) -> dict[str, Any]:
    """Execute ``formulate.lean_obligations``."""
    job_ctx = unit.job
    run_root = Path(job_ctx.run_root).resolve()
    load_out = unit.output("load.select_candidates")

    if load_out.get("terminal_status") == ProducerStatus.NOT_APPLICABLE.value or load_out.get("status") == LeanFormalizationStatus.NOT_APPLICABLE.value:
        ob_path = unit.unit_root / "obligations.json"
        atomic_json(ob_path, {"status": "not_applicable", "items": []})
        return {
            "artifact": run_relative_ref(run_root, ob_path),
            "status": "not_applicable",
            "formulated_count": 0,
            "gaps": [],
            "terminal_status": ProducerStatus.NOT_APPLICABLE.value,
        }

    sel_ref = load_out["artifact"]
    sel_doc = json.loads((run_root / str(sel_ref["path"])).read_text(encoding="utf-8"))
    candidates = [CandidateFinding.from_mapping(raw) for raw in sel_doc.get("candidates") or ()]

    cache_dirs = job_ctx.dir_inputs(LEAN_BUILD_CACHE)
    lake_root = locate_lake_package_root(cache_dirs[0].path) if cache_dirs else None
    all_modules = discover_lean_modules(lake_root, max_module_bytes=settings.max_lean_module_bytes)
    available_module_names = frozenset(all_modules.keys())

    cov_doc: Mapping[str, Any] = {}
    cov_inputs = job_ctx.inputs(LEAN_FORMALIZATION_COVERAGE)
    if cov_inputs:
        try:
            loaded_cov = cov_inputs[0].read_json()
            if isinstance(loaded_cov, Mapping):
                cov_doc = loaded_cov
        except (OSError, ValueError):
            cov_doc = {}

    modeled_indices = [
        idx
        for idx, cand in enumerate(candidates)
        if cand.modeled and cand.initial_verdict is None
    ]

    gaps: list[str] = []
    effective_infer: Infer | None = infer if infer is not None else (default_infer if use_default_infer else None)
    profile = settings.models["default"]
    model_meta = {
        "provider": profile.provider,
        "model": profile.model,
        "reasoning": profile.reasoning,
    }

    outcomes_by_index: dict[int, dict[str, Any]] = {}

    if modeled_indices and (not settings.enable_model_formulation or effective_infer is None):
        reason_str = (
            "enable_model_formulation is disabled"
            if not settings.enable_model_formulation
            else "no inference transport is configured for lean_obligation_writer"
        )
        _, msg = record_lean_gap(
            job_ctx,
            f"{reason_str}; marking {len(modeled_indices)} modeled candidate(s) inconclusive",
            unit_id=unit.unit_id,
            category="model_unavailable",
        )
        gaps.append(msg)
        for idx in modeled_indices:
            cand = candidates[idx]
            slug = safe_claim_slug(idx, cand.claim_id)
            receipt_doc = {
                "schema": CELL_RECEIPT_SCHEMA,
                "claim_id": cand.claim_id,
                "status": "skipped_model_unavailable",
                "reason": msg,
                "attempts": 0,
                "remediation_attempts_used": 0,
            }
            job_ctx.write_json(
                LEAN_VERIFICATION_CELLS,
                f"cells/{slug}/formulation-receipt.json",
                receipt_doc,
            )
            outcomes_by_index[idx] = {
                "candidate": cand.to_dict(),
                "status": "inconclusive",
                "proposal": None,
                "reason": msg,
            }
    elif modeled_indices:
        assert effective_infer is not None
        model_call = measured(effective_infer, unit)
        guidance_prompt, guidance_sha256 = publish_worker_guidance(
            repository_root,
            run_root,
            WORKER_ID,
            model=model_meta,
        )
        cov_files_by_path = {
            str(entry.get("path")): dict(entry)
            for entry in (cov_doc.get("files") or ())
            if isinstance(entry, Mapping) and isinstance(entry.get("path"), str)
        }
        laws_by_id = {
            str(entry.get("law_id")): dict(entry)
            for entry in (cov_doc.get("laws") or ())
            if isinstance(entry, Mapping) and isinstance(entry.get("law_id"), str)
        }
        wanted_source_paths = sorted(
            {path for cand in candidates if cand.modeled for path in cand.affected_files}
        )
        source_lines_by_path = _read_source_lines_by_path(job_ctx, wanted_source_paths)

        raw_job_settings = (
            job_ctx.config.settings if isinstance(job_ctx.config.settings, Mapping) else {}
        )
        explicit_rem = (
            raw_job_settings.get("response_remediation_attempts")
            if isinstance(raw_job_settings.get("response_remediation_attempts"), int)
            else None
        )
        max_remediation = (
            0
            if not settings.retry.retry_on_invalid_output
            else resolve_response_remediation_attempts(
                explicit_rem,
                settings=raw_job_settings,
                run_root=run_root,
            )
        )
        if settings.retry.retry_on_invalid_output and max_remediation == 0 and not safety.active():
            max_remediation = settings.retry.max_attempts

        def _formulate_one(idx: int, cand: CandidateFinding) -> dict[str, Any]:
            slug = safe_claim_slug(idx, cand.claim_id)
            selected_mods = _select_modules_for_candidate(
                cand,
                all_modules,
                max_lean_module_bytes=settings.max_lean_module_bytes,
            )
            ordered_paths = [
                *(p for p in cand.modeled_files if p in source_lines_by_path),
                *(
                    p
                    for p in cand.affected_files
                    if p not in set(cand.modeled_files) and p in source_lines_by_path
                ),
            ]
            excerpts_by_file = [
                slice_bounded_source_windows(
                    source_lines_by_path[path],
                    path=path,
                    line_spans=cand.line_spans.get(path) or (),
                    modeled_line_ranges=(cov_files_by_path.get(path) or {}).get("modeled_line_ranges") or (),
                    max_excerpt_lines=settings.max_excerpt_lines,
                )
                for path in ordered_paths
            ]
            cand_cov = [
                cov_files_by_path[p]
                for p in cand.affected_files
                if p in cov_files_by_path
            ]
            cand_laws = [
                laws_by_id[law_id]
                for law_id in cand.laws
                if law_id in laws_by_id
            ]
            summary: dict[str, Any] = {
                "task": "formulate_lean_obligation",
                "framing": (
                    "Mathematical specification consistency and constructive property-negation analysis "
                    "over the supplied Lean 4 formalization modules."
                ),
                "guidance_bundle_sha256": guidance_sha256,
                "candidate_property": {
                    "claim_id": cand.claim_id,
                    "title": cand.title,
                    "statement": cand.statement,
                    "weakness_cwe": cand.weakness_cwe,
                    "property_category": cand.security_predicate,
                    "affected_files": list(cand.affected_files),
                    "line_spans": {
                        p: [[s, e] for s, e in spans]
                        for p, spans in sorted(cand.line_spans.items())
                    },
                },
                "available_lean_modules": sorted(available_module_names),
                "lean_module_sources": selected_mods,
                "coverage_entries": cand_cov,
                "formalization_laws": cand_laws,
                "whole_value_models": list(cov_doc.get("whole_value_models") or ())[:16],
                "projections": list(cov_doc.get("projections") or ())[:16],
                "source_excerpts": [excerpt for excerpts in excerpts_by_file for excerpt in excerpts],
                "response_contract": compile_response_contract(
                    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                    role=WORKER_ROLE,
                ),
            }
            base_request = ModelRequest(
                schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                persona="",
                role=WORKER_ROLE,
                guidance=guidance_prompt,
                summary=summary,
                allowed_scanners=(),
                allowed_build_systems=(),
                allowed_components=(),
                allowed_paths=cand.affected_files,
                allowed_build_units=(),
                provider=profile.provider,
                model=profile.model,
                reasoning=profile.reasoning,
                max_input_tokens=profile.max_input_tokens,
                max_output_tokens=profile.max_output_tokens,
            )
            base_request, files_gap = fit_source_excerpts(base_request, excerpts_by_file)
            if files_gap is not None:
                cand = replace(cand, source_gaps=(files_gap,))
                record_lean_gap(
                    job_ctx,
                    f"obligation formulation for {cand.claim_id}: {files_gap}",
                    unit_id=unit.unit_id,
                    scope_id=cand.claim_id,
                    category="capacity_cap",
                )

            asked_model = profile.model

            def _ask(req: ModelRequest) -> ModelResult:
                nonlocal asked_model
                asked_model = req.model
                return model_call(req, timeout_seconds=profile.timeout_seconds)

            refusals = RefusalFallback()
            answered_by: dict[str, Any] | None = None
            current_req = base_request
            rem_used = 0
            provider_attempts = 0
            total_calls = 0
            last_fault_cause: str | None = None
            recorded_errors: list[str] = []

            while True:
                raw_out: str | None = None
                parsed_prop: Any = None
                total_calls += 1
                try:
                    result = refusals.call(_ask, current_req, retry=total_calls > 1)
                    answered_by = refusal_fallback_of(result)
                    raw_out = result.raw_response
                    parsed_prop = result.proposal
                    validated = validate_obligation_proposal(
                        result.proposal,
                        repository_root=repository_root,
                        available_modules=available_module_names,
                        max_lean_module_bytes=settings.max_lean_module_bytes,
                    )
                    if rem_used > 0:
                        emit_remediation_succeeded(
                            attempt=rem_used,
                            max_attempts=max_remediation,
                            fault_cause_resolved=last_fault_cause or "schema_validation_error",
                            schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                            role=WORKER_ROLE,
                            cell_id=cand.claim_id,
                            provider=profile.provider,
                            model=asked_model,
                            run_root=run_root,
                            job_id=job_ctx.config.job_id,
                        )
                    job_ctx.write_json(
                        LEAN_VERIFICATION_CELLS,
                        f"cells/{slug}/formulation-receipt.json",
                        {
                            "schema": CELL_RECEIPT_SCHEMA,
                            "claim_id": cand.claim_id,
                            "guidance_bundle_sha256": guidance_sha256,
                            "status": "succeeded",
                            "attempts": total_calls,
                            "remediation_attempts_used": rem_used,
                            "proposal": validated,
                            "errors": recorded_errors,
                            **({"refusal_fallback": answered_by} if answered_by else {}),
                        },
                    )
                    return {
                        "candidate": cand.to_dict(),
                        "status": "formulated" if validated["disposition"] == "formulated" else validated["disposition"],
                        "proposal": validated,
                        "reason": validated["rationale"],
                        **({"refusal_fallback": answered_by} if answered_by else {}),
                    }
                except (ObligationProposalRejected, ModelOutputError) as exc:
                    answered_by = refusal_fallback_of(exc) or answered_by
                    remediable = isinstance(exc, ObligationProposalRejected) or is_remediable_output_failure(
                        exc,
                        raw_output=raw_out,
                        parsed_proposal=parsed_prop,
                    )
                    diag = extract_output_fault_diagnostics(
                        exc.errors if isinstance(exc, ObligationProposalRejected) else exc,
                        raw_output=raw_out,
                        parsed_proposal=parsed_prop,
                        expected_schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                    )
                    recorded_errors.extend(diag.fault_reasons[:4])
                    if remediable and not safety.active() and rem_used < max_remediation:
                        rem_used += 1
                        last_fault_cause = diag.fault_cause
                        emit_remediation_started(
                            attempt=rem_used,
                            max_attempts=max_remediation,
                            fault_cause=diag.fault_cause,
                            error_count=len(diag.fault_reasons),
                            schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                            role=WORKER_ROLE,
                            cell_id=cand.claim_id,
                            provider=profile.provider,
                            model=asked_model,
                            run_root=run_root,
                            job_id=job_ctx.config.job_id,
                        )
                        current_req = replace(
                            base_request,
                            repair_errors=diag.fault_reasons,
                            prior_response=diag.previous_response,
                            remediation_attempt=rem_used,
                        )
                        continue
                    if rem_used > 0:
                        emit_remediation_exhausted(
                            attempts_tried=rem_used,
                            last_fault_cause=last_fault_cause or diag.fault_cause,
                            schema=LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                            role=WORKER_ROLE,
                            cell_id=cand.claim_id,
                            provider=profile.provider,
                            model=asked_model,
                            run_root=run_root,
                            job_id=job_ctx.config.job_id,
                        )
                    _, gap_msg = record_lean_gap(
                        job_ctx,
                        f"obligation formulation for {cand.claim_id} failed validation after {total_calls} call(s): {diag.fault_reasons[0]}",
                        unit_id=unit.unit_id,
                        scope_id=cand.claim_id,
                        category="model_output_invalid",
                    )
                    job_ctx.write_json(
                        LEAN_VERIFICATION_CELLS,
                        f"cells/{slug}/formulation-receipt.json",
                        {
                            "schema": CELL_RECEIPT_SCHEMA,
                            "claim_id": cand.claim_id,
                            "guidance_bundle_sha256": guidance_sha256,
                            "status": "inconclusive",
                            "attempts": total_calls,
                            "remediation_attempts_used": rem_used,
                            "proposal": None,
                            "errors": recorded_errors[:16],
                            **({"refusal_fallback": answered_by} if answered_by else {}),
                        },
                    )
                    return {
                        "candidate": cand.to_dict(),
                        "status": "inconclusive",
                        "proposal": None,
                        "reason": gap_msg,
                        "gap": gap_msg,
                    }
                except (KeyboardInterrupt, SystemExit):
                    raise
                except Exception as exc:  # noqa: BLE001
                    provider_attempts += 1
                    answered_by = refusal_fallback_of(exc)
                    err_desc = f"{type(exc).__name__}: {exc}"[:300]
                    recorded_errors.append(err_desc)
                    is_timeout = isinstance(exc, (ModelTimeout, TimeoutError))
                    can_retry = (
                        (settings.retry.retry_on_timeout if is_timeout else settings.retry.retry_on_provider_error)
                        and isinstance(exc, (ProviderError, ModelTimeout, TimeoutError, RuntimeError, OSError))
                        and not safety.active()
                        and not unanswered_refusal(exc)
                        and provider_attempts < settings.retry.max_attempts
                    )
                    if can_retry:
                        continue
                    _, gap_msg = record_lean_gap(
                        job_ctx,
                        f"obligation formulation provider fault for {cand.claim_id} after {provider_attempts} attempt(s): {err_desc}",
                        unit_id=unit.unit_id,
                        scope_id=cand.claim_id,
                        category="timeout" if is_timeout else "provider_error",
                        retryable=False,
                    )
                    job_ctx.write_json(
                        LEAN_VERIFICATION_CELLS,
                        f"cells/{slug}/formulation-receipt.json",
                        {
                            "schema": CELL_RECEIPT_SCHEMA,
                            "claim_id": cand.claim_id,
                            "guidance_bundle_sha256": guidance_sha256,
                            "status": "provider_error",
                            "attempts": total_calls,
                            "remediation_attempts_used": rem_used,
                            "proposal": None,
                            "errors": recorded_errors[:16],
                            **({"refusal_fallback": answered_by} if answered_by else {}),
                        },
                    )
                    return {
                        "candidate": cand.to_dict(),
                        "status": "inconclusive",
                        "proposal": None,
                        "reason": gap_msg,
                        "gap": gap_msg,
                    }

        def _dispatch_safe(idx: int) -> dict[str, Any]:
            cand = candidates[idx]
            return safe_item_call(
                _formulate_one,
                idx,
                cand,
                job_ctx=job_ctx,
                unit_id=unit.unit_id,
                item_id=cand.claim_id,
                on_fault=lambda bounded: {
                    "candidate": cand.to_dict(),
                    "status": "inconclusive",
                    "proposal": None,
                    "reason": bounded,
                    "gap": bounded,
                },
            )

        if settings.formulation_workers == 1 or len(modeled_indices) == 1:
            for idx in modeled_indices:
                outcomes_by_index[idx] = _dispatch_safe(idx)
        else:
            with (CapacityExecutor(slots_for(settings.formulation_workers), thread_name_prefix="lean-obligations")
                  if settings.formulation_workers == AUTO
                  else PublicationThreadPoolExecutor(
                      max_workers=min(settings.formulation_workers, len(modeled_indices)),
                      thread_name_prefix="lean-obligations")) as pool:
                futs = {idx: pool.submit(_dispatch_safe, idx) for idx in modeled_indices}
                for idx in modeled_indices:
                    outcomes_by_index[idx] = futs[idx].result()

    items: list[dict[str, Any]] = []
    formulated_count = 0
    for idx, cand in enumerate(candidates):
        if idx in outcomes_by_index:
            out_row = outcomes_by_index[idx]
            if out_row.get("status") == "formulated":
                formulated_count += 1
            if isinstance(out_row.get("gap"), str) and out_row["gap"] not in gaps:
                gaps.append(out_row["gap"])
            gaps.extend(f"{cand.claim_id}: {gap}" for gap in out_row["candidate"].get("source_gaps") or ())
            items.append(out_row)
        else:
            items.append({
                "candidate": cand.to_dict(),
                "status": cand.initial_verdict or LeanVerdict.UNMODELED_SCOPE.value,
                "proposal": None,
                "reason": cand.initial_summary or "Skipped obligation formulation.",
            })

    ob_path = unit.unit_root / "obligations.json"
    atomic_json(ob_path, {"status": "degraded" if gaps else "ready", "items": items})
    return {
        "artifact": run_relative_ref(run_root, ob_path),
        "status": "degraded" if gaps else "ready",
        "formulated_count": formulated_count,
        "gaps": gaps,
        "terminal_status": (
            ProducerStatus.COMPLETED_WITH_GAPS.value if gaps else ProducerStatus.SUCCEEDED.value
        ),
    }
