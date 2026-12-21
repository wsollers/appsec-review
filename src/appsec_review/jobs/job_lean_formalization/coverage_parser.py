"""Markdown coverage and component-law parser for ``formalization/coverage.md`` and ``components.md``.

Produces schema-compliant ``appsec-review/lean-formalization-coverage/1`` documents combining
per-file coverage status (``Partial`` / ``Excluded`` / ``Unsupported``), referenced laws,
``Whole value model`` vs. ``Projection`` fidelity boundaries, and verified ``check-sources.sh``
excerpt digests and line spans.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
import re
from typing import Any

from appsec_review.lean.contracts import (
    LEAN_FORMALIZATION_COVERAGE_SCHEMA,
    LeanFileCoverageStatus,
    LeanModelFidelity,
)

from .excerpts import ExcerptVerificationSummary, extract_sed_excerpt_bytes, validate_safe_target_file

_SEPARATOR_CELL_RE = re.compile(r"^:?-{2,}:?$")
_LEAN_LINK_RE = re.compile(r"\[[^\]]+\]\((?:[^)]*/)?(?P<mod>[A-Za-z_][A-Za-z0-9_]*)\.lean\)")
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_QUALIFIED_REF_RE = re.compile(r"`(?P<ns>[A-Z][A-Za-z0-9_]*)\.[A-Za-z_][A-Za-z0-9_']*`")
_NAMESPACE_LINE_RE = re.compile(r"(?m)^\s*namespace\s+([A-Za-z_][A-Za-z0-9_.]*)\s*$")
_LINE_RANGE_NOTE_RE = re.compile(r"\b([1-9][0-9]*)(?:-([1-9][0-9]*))?\b")
_IDENT_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_VALID_STATUSES: Mapping[str, str] = {
    "partial": LeanFileCoverageStatus.PARTIAL.value,
    "excluded": LeanFileCoverageStatus.EXCLUDED.value,
    "unsupported": LeanFileCoverageStatus.UNSUPPORTED.value,
}


def build_empty_coverage_document(run_id: str, *, status: str) -> dict[str, Any]:
    """Build a schema-valid empty coverage document for ``not_applicable`` or ``degraded`` states."""
    if status not in {"available", "not_applicable", "degraded"}:
        status = "degraded"
    return {
        "schema": LEAN_FORMALIZATION_COVERAGE_SCHEMA,
        "run_id": str(run_id)[:200] or "unknown-run",
        "status": status,
        "files": [],
        "laws": [],
        "whole_value_models": [],
        "projections": [],
    }


def _split_pipe_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    cells: list[str] = []
    cur: list[str] = []
    in_code = False
    escaped = False
    for ch in stripped:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            cur.append(ch)
            continue
        if ch == "`":
            in_code = not in_code
            cur.append(ch)
            continue
        if ch == "|" and not in_code:
            cells.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    cells.append("".join(cur).strip())
    return cells


def _is_separator_row(cells: Sequence[str]) -> bool:
    return bool(cells) and all(_SEPARATOR_CELL_RE.fullmatch(c.strip()) is not None for c in cells)


def parse_markdown_tables(markdown_text: str) -> list[tuple[list[str], list[list[str]]]]:
    """Extract pipe tables as ``[(headers, rows), ...]`` in document order."""
    lines = markdown_text.splitlines()
    tables: list[tuple[list[str], list[list[str]]]] = []
    idx = 0
    total = len(lines)
    while idx + 1 < total:
        raw_hdr = lines[idx].strip()
        raw_sep = lines[idx + 1].strip()
        if "|" in raw_hdr and "|" in raw_sep and not raw_hdr.startswith(">"):
            hdr_cells = _split_pipe_row(raw_hdr)
            sep_cells = _split_pipe_row(raw_sep)
            if len(hdr_cells) >= 2 and len(hdr_cells) == len(sep_cells) and _is_separator_row(sep_cells):
                rows: list[list[str]] = []
                idx += 2
                while idx < total:
                    row_line = lines[idx].strip()
                    if not row_line or "|" not in row_line or row_line.startswith(">"):
                        break
                    row_cells = _split_pipe_row(row_line)
                    if _is_separator_row(row_cells):
                        break
                    if len(row_cells) < len(hdr_cells):
                        row_cells.extend([""] * (len(hdr_cells) - len(row_cells)))
                    rows.append(row_cells[: len(hdr_cells)])
                    idx += 1
                tables.append((hdr_cells, rows))
                continue
        idx += 1
    return tables


def _discover_namespace_map(lake_dir: Path | None, roots: Sequence[str]) -> tuple[set[str], dict[str, list[str]]]:
    known_modules: set[str] = {str(r).strip() for r in roots if str(r).strip()}
    ns_to_modules: dict[str, list[str]] = {}
    if lake_dir is None or not lake_dir.is_dir() or lake_dir.is_symlink():
        return known_modules, ns_to_modules
    for lean_file in sorted(lake_dir.glob("*.lean")):
        if lean_file.is_symlink() or not lean_file.is_file() or lean_file.name == "lakefile.lean":
            continue
        mod_name = lean_file.stem
        known_modules.add(mod_name)
        try:
            if lean_file.stat().st_size > 2 * 1024 * 1024:
                continue
            text = lean_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in _NAMESPACE_LINE_RE.finditer(text):
            top_ns = match.group(1).split(".", 1)[0]
            bucket = ns_to_modules.setdefault(top_ns, [])
            if mod_name not in bucket:
                bucket.append(mod_name)
    return known_modules, ns_to_modules


def _extract_lean_modules(
    text: str,
    *,
    known_modules: set[str],
    ns_to_modules: Mapping[str, Sequence[str]],
) -> list[str]:
    found: list[str] = []
    for match in _LEAN_LINK_RE.finditer(text):
        mod = match.group("mod")[:128]
        known_modules.add(mod)
        if mod not in found:
            found.append(mod)
    for match in _QUALIFIED_REF_RE.finditer(text):
        ns = match.group("ns")
        if ns in known_modules and ns not in found:
            found.append(ns[:128])
        elif ns in ns_to_modules:
            for mapped in ns_to_modules[ns]:
                if mapped not in found:
                    found.append(mapped[:128])
    return found[:32]


def _extract_law_tokens_from_prefix(prefix: str, known_laws: set[str]) -> list[str]:
    laws: list[str] = []
    combined_re = re.compile(
        r"(?<![A-Za-z0-9_.-])(?:(?P<rs>[A-Z])-(?P<re>[A-Z])|(?P<single>[A-Z][0-9]{0,3}))(?![A-Za-z0-9_+-])"
    )
    for match in combined_re.finditer(prefix):
        if match.group("rs") is not None and match.group("re") is not None:
            start_ch, end_ch = match.group("rs"), match.group("re")
            if ord(start_ch) <= ord(end_ch) and (ord(end_ch) - ord(start_ch)) <= 25:
                for code in range(ord(start_ch), ord(end_ch) + 1):
                    letter = chr(code)
                    if (not known_laws or letter in known_laws) and letter not in laws:
                        laws.append(letter)
            continue
        tok = match.group("single")
        if tok is None:
            continue
        if known_laws:
            if tok in known_laws and tok not in laws:
                laws.append(tok)
        elif len(tok) == 1 and tok not in laws:
            laws.append(tok)
    return laws


def _extract_referenced_laws(notes: str, known_laws: set[str]) -> list[str]:
    stripped = notes.strip()
    if not stripped:
        return []
    laws: list[str] = []
    # Case 1: "<law list>: <details>", e.g. "A, D: 19-23..." or "D-F: 19-33..." or "A and original P1-P3: ..."
    if ":" in stripped:
        head, _ = stripped.split(":", 1)
        if len(head) <= 48:
            for item in _extract_law_tokens_from_prefix(head, known_laws):
                if item not in laws:
                    laws.append(item)
    # Case 2: "<law> plus ..." at start of text, e.g. "C plus 98-163..." or "G plus 13-25..."
    plus_match = re.match(r"^([A-Z](?:-[A-Z])?(?:\s*,\s*[A-Z])*)\s+plus\b", stripped)
    if plus_match is not None:
        for item in _extract_law_tokens_from_prefix(plus_match.group(1), known_laws):
            if item not in laws:
                laws.append(item)
    # Case 3: explicit "Law X" or "Laws X, Y"
    for explicit in re.finditer(r"\bLaws?\s+([A-Z0-9,\s-]+)", stripped):
        for item in _extract_law_tokens_from_prefix(explicit.group(1), known_laws):
            if item not in laws:
                laws.append(item)
    return laws[:64]


def _parse_boundary_row(
    col_symbols: str,
    col_assumptions: str,
    *,
    known_modules: set[str],
    ns_to_modules: Mapping[str, Sequence[str]],
    laws_by_id: Mapping[str, Mapping[str, Any]],
    known_laws: set[str],
) -> tuple[dict[str, Any], list[str], set[str]]:
    inline_syms = [m.group(1).strip()[:200] for m in _INLINE_CODE_RE.finditer(col_symbols) if m.group(1).strip()]
    symbols = inline_syms[:32] if inline_syms else ([col_symbols.strip()[:200]] if col_symbols.strip() else [])
    mods = _extract_lean_modules(
        f"{col_symbols} {col_assumptions}",
        known_modules=known_modules,
        ns_to_modules=ns_to_modules,
    )
    row_laws = _extract_referenced_laws(col_assumptions, known_laws)
    for lid in row_laws:
        law_entry = laws_by_id.get(lid)
        if law_entry is not None:
            for lm in law_entry.get("lean_modules", ()):
                if lm not in mods and len(mods) < 32:
                    mods.append(lm)

    # Extract concrete C/C++ identifier names from backticked symbols (e.g. BlobCache::put -> {BlobCache, put})
    ident_set: set[str] = set()
    for sym in inline_syms:
        if "::" in sym:
            ident_set.add(sym.split("::")[-1].strip("()"))
            ident_set.add(sym.strip("()"))
        elif _IDENT_TOKEN_RE.fullmatch(sym):
            ident_set.add(sym)
    entry = {
        "symbols": symbols,
        "lean_modules": mods[:32],
        "assumptions": col_assumptions.strip()[:2000],
    }
    return entry, row_laws, ident_set


def _parse_fallback_note_ranges(notes: str) -> list[list[int]]:
    """Extract explicit line spans from notes when a Partial file has no check-sources.sh entry."""
    body = notes.split(":", 1)[1] if ":" in notes else notes
    clause = body.split(";", 1)[0]
    ranges: list[list[int]] = []
    for match in _LINE_RANGE_NOTE_RE.finditer(clause):
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        if 1 <= start <= end <= 1_000_000:
            pair = [start, end]
            if pair not in ranges:
                ranges.append(pair)
    return ranges[:256]


def _read_modeled_identifiers(
    target_root: Path | None,
    rel_path: str,
    ranges: Sequence[tuple[int, int]],
) -> set[str]:
    if target_root is None:
        return set()
    safe_file, err = validate_safe_target_file(target_root, rel_path)
    if safe_file is None or err is not None:
        return set()
    try:
        raw = safe_file.read_bytes()
    except OSError:
        return set()
    sample_bytes = extract_sed_excerpt_bytes(raw, ranges) if ranges else raw[:262_144]
    text = sample_bytes.decode("utf-8", errors="replace")
    return set(_IDENT_TOKEN_RE.findall(text))


def _row_mentions_file(raw_col0: str, raw_col1: str, rel_path: str) -> bool:
    combined = f"{raw_col0} {raw_col1}"
    if rel_path in combined:
        return True
    stem = Path(rel_path).name
    if stem and re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(stem)}(?![A-Za-z0-9_.-])", combined):
        return True
    return False


def parse_formalization_coverage(
    *,
    run_id: str,
    coverage_markdown: str | None,
    components_markdown: str | None,
    excerpts: ExcerptVerificationSummary,
    target_root: Path | None = None,
    lake_dir: Path | None = None,
    roots: Sequence[str] = (),
) -> dict[str, Any]:
    """Parse ``coverage.md`` + ``components.md`` + ``check-sources.sh`` into coverage JSON."""
    known_modules, ns_to_modules = _discover_namespace_map(lake_dir, roots)
    cov_tables = parse_markdown_tables(coverage_markdown or "")
    comp_tables = parse_markdown_tables(components_markdown or "")

    comp_laws: dict[str, tuple[str, str, list[str]]] = {}
    for headers, rows in comp_tables:
        hdr_lower = [h.strip().lower() for h in headers]
        if len(hdr_lower) >= 2 and hdr_lower[0] in {"id", "law"} and "law" in hdr_lower[1]:
            for row in rows:
                law_id = row[0].strip("` ").strip()[:64]
                if not law_id:
                    continue
                obs_law = row[1].strip()
                basis = row[2].strip() if len(row) >= 3 else ""
                mods = _extract_lean_modules(
                    " ".join(row[1:]),
                    known_modules=known_modules,
                    ns_to_modules=ns_to_modules,
                )
                comp_laws[law_id] = (obs_law, basis, mods)

    laws_list: list[dict[str, Any]] = []
    laws_by_id: dict[str, dict[str, Any]] = {}
    wvm_raw_rows: list[tuple[str, str]] = []
    proj_raw_rows: list[tuple[str, str]] = []
    file_raw_rows: list[tuple[str, str, str]] = []

    for headers, rows in cov_tables:
        hdr_lower = [h.strip().lower() for h in headers]
        first = hdr_lower[0]
        if first == "law" and len(hdr_lower) >= 2:
            for row in rows:
                law_id = row[0].strip("` ").strip()[:64]
                if not law_id:
                    continue
                ev_text = row[1].strip()
                mods = _extract_lean_modules(
                    ev_text,
                    known_modules=known_modules,
                    ns_to_modules=ns_to_modules,
                )
                if law_id in comp_laws:
                    obs_law, _basis, comp_mods = comp_laws[law_id]
                    for cm in comp_mods:
                        if cm not in mods and len(mods) < 32:
                            mods.append(cm)
                    summary = f"{obs_law} {ev_text}".strip() if ev_text else obs_law
                else:
                    summary = ev_text
                entry = {
                    "law_id": law_id,
                    "lean_modules": mods[:32],
                    "summary": summary[:2000],
                }
                if law_id not in laws_by_id and len(laws_list) < 256:
                    laws_by_id[law_id] = entry
                    laws_list.append(entry)
        elif "whole value model" in first and len(hdr_lower) >= 2:
            for row in rows:
                wvm_raw_rows.append((row[0], row[1]))
        elif first == "projection" and len(hdr_lower) >= 2:
            for row in rows:
                proj_raw_rows.append((row[0], row[1]))
        elif first == "file" and len(hdr_lower) >= 2 and "status" in hdr_lower[1]:
            for row in rows:
                path_cell = row[0].strip().strip("`").strip()
                status_cell = row[1].strip().strip("`").strip()
                notes_cell = row[2].strip() if len(row) >= 3 else ""
                if path_cell:
                    file_raw_rows.append((path_cell, status_cell, notes_cell))

    for law_id, (obs_law, basis, comp_mods) in comp_laws.items():
        if law_id not in laws_by_id and len(laws_list) < 256:
            summary = f"{obs_law} ({basis})".strip() if basis else obs_law
            entry = {
                "law_id": law_id,
                "lean_modules": comp_mods[:32],
                "summary": summary[:2000],
            }
            laws_by_id[law_id] = entry
            laws_list.append(entry)

    known_laws = set(laws_by_id)

    whole_value_models: list[dict[str, Any]] = []
    wvm_meta: list[tuple[dict[str, Any], list[str], set[str], str, str]] = []
    for col0, col1 in wvm_raw_rows[:256]:
        entry, row_laws, idents = _parse_boundary_row(
            col0,
            col1,
            known_modules=known_modules,
            ns_to_modules=ns_to_modules,
            laws_by_id=laws_by_id,
            known_laws=known_laws,
        )
        whole_value_models.append(entry)
        wvm_meta.append((entry, row_laws, idents, col0, col1))

    projections: list[dict[str, Any]] = []
    proj_meta: list[tuple[dict[str, Any], list[str], set[str], str, str]] = []
    for col0, col1 in proj_raw_rows[:256]:
        entry, row_laws, idents = _parse_boundary_row(
            col0,
            col1,
            known_modules=known_modules,
            ns_to_modules=ns_to_modules,
            laws_by_id=laws_by_id,
            known_laws=known_laws,
        )
        projections.append(entry)
        proj_meta.append((entry, row_laws, idents, col0, col1))

    wvm_laws = {lid for _, rlaws, _, _, _ in wvm_meta for lid in rlaws}
    proj_laws = {lid for _, rlaws, _, _, _ in proj_meta for lid in rlaws}

    if not file_raw_rows and excerpts.results:
        for ex in excerpts.results:
            file_raw_rows.append((ex.rel_path, LeanFileCoverageStatus.PARTIAL.value, f"Excerpt {ex.sed_spec}"))

    files_out: list[dict[str, Any]] = []
    for raw_path, raw_status, notes in file_raw_rows[:5000]:
        cov_status = _VALID_STATUSES.get(raw_status.lower(), LeanFileCoverageStatus.UNSUPPORTED.value)
        ex_res = excerpts.by_path.get(raw_path)

        if cov_status != LeanFileCoverageStatus.PARTIAL.value:
            files_out.append(
                {
                    "path": raw_path[:512],
                    "coverage_status": cov_status,
                    "model_fidelity": LeanModelFidelity.UNMODELED.value,
                    "excerpt_verified": bool(ex_res.matched) if ex_res is not None else False,
                    "expected_sha256": ex_res.expected_sha256 if ex_res is not None else None,
                    "observed_sha256": ex_res.observed_sha256 if ex_res is not None else None,
                    "modeled_line_ranges": (
                        [[s, e] for s, e in ex_res.modeled_line_ranges[:256]] if ex_res is not None else []
                    ),
                    "laws": [],
                    "lean_modules": [],
                    "notes": notes[:1000],
                }
            )
            continue

        file_laws = _extract_referenced_laws(notes, known_laws)
        ranges_tuples: tuple[tuple[int, int], ...] = (
            ex_res.modeled_line_ranges if ex_res is not None else ()
        )
        if ex_res is not None:
            modeled_ranges = [[s, e] for s, e in ex_res.modeled_line_ranges[:256]]
        else:
            modeled_ranges = _parse_fallback_note_ranges(notes)
            ranges_tuples = tuple((pair[0], pair[1]) for pair in modeled_ranges)

        file_idents = _read_modeled_identifiers(target_root, raw_path, ranges_tuples)
        note_idents = set(_IDENT_TOKEN_RE.findall(notes))
        all_idents = file_idents | note_idents

        matched_wvm_mods: list[str] = []
        matched_proj_mods: list[str] = []
        has_wvm_hit = False
        has_proj_hit = False

        notes_lower = notes.lower()
        explicit_wvm = "whole value model" in notes_lower or "whole-value model" in notes_lower
        explicit_proj = "projection" in notes_lower

        for entry, _rlaws, idents, col0, col1 in wvm_meta:
            if (idents and (idents & all_idents)) or _row_mentions_file(col0, col1, raw_path):
                has_wvm_hit = True
                for lm in entry["lean_modules"]:
                    if lm not in matched_wvm_mods:
                        matched_wvm_mods.append(lm)

        for entry, _rlaws, idents, col0, col1 in proj_meta:
            if (idents and (idents & all_idents)) or _row_mentions_file(col0, col1, raw_path):
                has_proj_hit = True
                for lm in entry["lean_modules"]:
                    if lm not in matched_proj_mods:
                        matched_proj_mods.append(lm)

        if not has_wvm_hit and not has_proj_hit and file_laws:
            if any(lid in wvm_laws for lid in file_laws) and not any(lid in proj_laws for lid in file_laws):
                has_wvm_hit = True
            elif any(lid in proj_laws for lid in file_laws):
                has_proj_hit = True

        if explicit_wvm and not explicit_proj:
            fidelity = LeanModelFidelity.WHOLE_VALUE_MODEL.value
        elif explicit_proj and not explicit_wvm:
            fidelity = LeanModelFidelity.PROJECTION.value
        elif has_wvm_hit and not has_proj_hit:
            fidelity = LeanModelFidelity.WHOLE_VALUE_MODEL.value
        else:
            fidelity = LeanModelFidelity.PROJECTION.value

        file_mods: list[str] = []
        for lid in file_laws:
            law_entry = laws_by_id.get(lid)
            if law_entry is not None:
                for lm in law_entry["lean_modules"]:
                    if lm not in file_mods:
                        file_mods.append(lm)
        for lm in (*matched_wvm_mods, *matched_proj_mods):
            if lm not in file_mods:
                file_mods.append(lm)
        for lm in _extract_lean_modules(notes, known_modules=known_modules, ns_to_modules=ns_to_modules):
            if lm not in file_mods:
                file_mods.append(lm)

        files_out.append(
            {
                "path": raw_path[:512],
                "coverage_status": cov_status,
                "model_fidelity": fidelity,
                "excerpt_verified": bool(ex_res.matched) if ex_res is not None else False,
                "expected_sha256": ex_res.expected_sha256 if ex_res is not None else None,
                "observed_sha256": ex_res.observed_sha256 if ex_res is not None else None,
                "modeled_line_ranges": modeled_ranges[:256],
                "laws": file_laws[:64],
                "lean_modules": file_mods[:64],
                "notes": notes[:1000],
            }
        )

    return {
        "schema": LEAN_FORMALIZATION_COVERAGE_SCHEMA,
        "run_id": str(run_id)[:200] or "unknown-run",
        "status": "available",
        "files": files_out,
        "laws": laws_list,
        "whole_value_models": whole_value_models,
        "projections": projections,
    }
