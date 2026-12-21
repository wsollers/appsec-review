"""Pure-Python ``check-sources.sh`` parser and byte-exact SHA-256 excerpt verifier.

Target shell scripts are untrusted target data and are NEVER executed. This module parses
``check <rel_path> '<sed_spec>' <expected_sha256>`` lines deterministically, rejects symlinks
and path escapes, extracts the exact 1-based inclusive sed line ranges preserving original line
bytes (matching ``sed -n '<spec>' <file> | sha256sum`` byte-for-byte), and verifies digests.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
from types import MappingProxyType

MAX_EXCERPT_FILE_BYTES = 64 * 1024 * 1024
MAX_SCRIPT_BYTES = 4 * 1024 * 1024

_SED_CMD_RE = re.compile(r"^(?P<start>[1-9][0-9]*)(?:,(?P<end>[1-9][0-9]*))?p$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class ExcerptSpec:
    rel_path: str
    sed_spec: str
    ranges: tuple[tuple[int, int], ...]
    expected_sha256: str


@dataclass(frozen=True, slots=True)
class ExcerptCheckResult:
    rel_path: str
    sed_spec: str
    modeled_line_ranges: tuple[tuple[int, int], ...]
    expected_sha256: str
    observed_sha256: str | None
    matched: bool
    missing_file: bool
    rejected_path: bool = False
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ExcerptVerificationSummary:
    script_present: bool
    results: tuple[ExcerptCheckResult, ...]
    by_path: Mapping[str, ExcerptCheckResult]
    total: int
    matched: int
    mismatched: int
    missing_files: int
    parse_errors: tuple[str, ...] = ()


def parse_sed_spec(sed_spec: str) -> tuple[tuple[int, int], ...]:
    """Parse a sed print specification like ``'19,23p;49p;51,52p'`` into 1-based inclusive ranges."""
    if not isinstance(sed_spec, str) or not sed_spec.strip():
        raise ValueError("sed specification must be a non-empty string")
    ranges: list[tuple[int, int]] = []
    for raw_part in sed_spec.replace("\n", ";").split(";"):
        part = raw_part.strip()
        if not part:
            continue
        match = _SED_CMD_RE.fullmatch(part)
        if match is None:
            raise ValueError(f"unsupported sed range command: {part!r}")
        start = int(match.group("start"))
        end = int(match.group("end")) if match.group("end") is not None else start
        if end < start:
            raise ValueError(f"reversed sed line range: {part!r}")
        ranges.append((start, end))
    if not ranges:
        raise ValueError(f"sed specification contains no print ranges: {sed_spec!r}")
    return tuple(ranges)


def _split_sed_lines(raw: bytes) -> list[bytes]:
    """Split file bytes on ``\\n`` preserving exact line bytes (including ``\\r\\n`` or final no-EOL)."""
    if not raw:
        return []
    parts = raw.split(b"\n")
    if parts[-1] == b"":
        return [chunk + b"\n" for chunk in parts[:-1]]
    return [chunk + b"\n" for chunk in parts[:-1]] + [parts[-1]]


def extract_sed_excerpt_bytes(raw: bytes, ranges: Sequence[tuple[int, int]]) -> bytes:
    """Extract exact bytes matching GNU ``sed -n '<spec>'`` over ``raw``."""
    lines = _split_sed_lines(raw)
    if not lines or not ranges:
        return b""
    total_lines = len(lines)
    candidate_lines: set[int] = set()
    for start, end in ranges:
        if start > total_lines:
            continue
        upper = min(end, total_lines)
        candidate_lines.update(range(start, upper + 1))
    if not candidate_lines:
        return b""
    output = bytearray()
    for lineno in sorted(candidate_lines):
        line_bytes = lines[lineno - 1]
        for start, end in ranges:
            if start <= lineno <= end:
                output.extend(line_bytes)
    return bytes(output)


def validate_safe_target_file(target_root: Path, rel_path: str) -> tuple[Path | None, str | None]:
    """Validate ``rel_path`` stays within ``target_root`` without ``..`` escapes or symlinks."""
    if (
        not isinstance(rel_path, str)
        or not rel_path.strip()
        or "\x00" in rel_path
        or "\\" in rel_path
        or ":" in rel_path
        or rel_path.startswith("/")
    ):
        return None, f"invalid_relative_path:{rel_path!r}"
    pure = PurePosixPath(rel_path)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return None, f"path_traversal_rejected:{rel_path}"

    resolved_root = Path(target_root).resolve()
    current = Path(target_root)
    for part in pure.parts:
        current = current / part
        try:
            st = current.lstat()
        except FileNotFoundError:
            return None, "missing_file"
        except OSError as exc:
            return None, f"stat_error:{type(exc).__name__}"
        if stat.S_ISLNK(st.st_mode):
            return None, f"symlink_rejected:{rel_path}"

    try:
        resolved_file = current.resolve()
    except OSError as exc:
        return None, f"resolve_error:{type(exc).__name__}"
    if not resolved_file.is_relative_to(resolved_root):
        return None, f"path_escapes_target_root:{rel_path}"

    try:
        final_st = current.lstat()
    except FileNotFoundError:
        return None, "missing_file"
    except OSError as exc:
        return None, f"stat_error:{type(exc).__name__}"
    if not stat.S_ISREG(final_st.st_mode):
        return None, f"not_regular_file:{rel_path}"
    if final_st.st_size > MAX_EXCERPT_FILE_BYTES:
        return None, f"file_exceeds_size_cap:{rel_path}"
    return current, None


def _logical_script_lines(script_text: str) -> list[tuple[int, str]]:
    """Join trailing-backslash continuation lines outside comments for deterministic parsing."""
    logical: list[tuple[int, str]] = []
    acc: list[str] = []
    start_lineno = 1
    for lineno, raw_line in enumerate(script_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not acc:
            if not stripped or stripped.startswith("#"):
                continue
            start_lineno = lineno
        if raw_line.endswith("\\") and not stripped.startswith("#"):
            acc.append(raw_line[:-1] + " ")
            continue
        acc.append(raw_line)
        logical.append((start_lineno, "".join(acc).strip()))
        acc = []
    if acc:
        logical.append((start_lineno, "".join(acc).strip()))
    return logical


def parse_check_sources_script(
    script_text: str,
    *,
    max_files: int = 512,
) -> tuple[tuple[ExcerptSpec, ...], tuple[str, ...]]:
    """Parse ``check <rel_path> <sed_spec> <expected_sha256>`` invocations from ``check-sources.sh``."""
    specs: list[ExcerptSpec] = []
    errors: list[str] = []
    in_func_body = False

    for lineno, line in _logical_script_lines(script_text):
        if in_func_body:
            if line == "}" or line.endswith("}"):
                in_func_body = False
            continue
        if re.match(r"^check\s*\(\s*\)\s*\{?", line):
            if not line.endswith("}"):
                in_func_body = True
            continue
        if not (line.startswith("check ") or line.startswith("check\t")):
            continue
        try:
            tokens = shlex.split(line, comments=True, posix=True)
        except ValueError as exc:
            errors.append(f"check-sources.sh:{lineno}: shell token error: {exc}")
            continue
        if len(tokens) != 4 or tokens[0] != "check":
            errors.append(
                f"check-sources.sh:{lineno}: expected 'check <path> <sed_spec> <sha256>', got {len(tokens)} token(s)"
            )
            continue
        _, rel_path, sed_spec, raw_digest = tokens
        digest = raw_digest.strip().lower()
        if _SHA256_RE.fullmatch(digest) is None:
            errors.append(f"check-sources.sh:{lineno}: invalid sha256 digest for {rel_path!r}")
            continue
        try:
            ranges = parse_sed_spec(sed_spec)
        except ValueError as exc:
            errors.append(f"check-sources.sh:{lineno}: {exc}")
            continue
        if len(specs) >= max_files:
            errors.append(
                f"check-sources.sh:{lineno}: exceeded max_source_excerpt_files={max_files}; remaining entries skipped"
            )
            break
        norm_rel = rel_path.strip()
        specs.append(
            ExcerptSpec(
                rel_path=norm_rel,
                sed_spec=sed_spec,
                ranges=ranges,
                expected_sha256=digest,
            )
        )
    return tuple(specs), tuple(errors)


def verify_source_excerpts(
    target_root: Path,
    script_path: Path,
    *,
    max_files: int = 512,
) -> ExcerptVerificationSummary:
    """Verify every ``check`` directive in ``script_path`` against ``target_root`` without shell execution."""
    resolved_root = Path(target_root).resolve()
    try:
        st = script_path.lstat()
    except FileNotFoundError:
        return ExcerptVerificationSummary(
            script_present=False,
            results=(),
            by_path=MappingProxyType({}),
            total=0,
            matched=0,
            mismatched=0,
            missing_files=0,
            parse_errors=(),
        )
    except OSError as exc:
        return ExcerptVerificationSummary(
            script_present=False,
            results=(),
            by_path=MappingProxyType({}),
            total=0,
            matched=0,
            mismatched=0,
            missing_files=0,
            parse_errors=(f"check-sources.sh stat error: {type(exc).__name__}: {exc}",),
        )

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ExcerptVerificationSummary(
            script_present=False,
            results=(),
            by_path=MappingProxyType({}),
            total=0,
            matched=0,
            mismatched=0,
            missing_files=0,
            parse_errors=("check-sources.sh rejected: symlink or non-regular file",),
        )
    if not script_path.resolve().is_relative_to(resolved_root):
        return ExcerptVerificationSummary(
            script_present=False,
            results=(),
            by_path=MappingProxyType({}),
            total=0,
            matched=0,
            mismatched=0,
            missing_files=0,
            parse_errors=("check-sources.sh rejected: path escapes target_root",),
        )
    if st.st_size > MAX_SCRIPT_BYTES:
        return ExcerptVerificationSummary(
            script_present=True,
            results=(),
            by_path=MappingProxyType({}),
            total=0,
            matched=0,
            mismatched=0,
            missing_files=0,
            parse_errors=(f"check-sources.sh exceeds {MAX_SCRIPT_BYTES} byte limit",),
        )

    script_text = script_path.read_text(encoding="utf-8", errors="replace")
    specs, parse_errors = parse_check_sources_script(script_text, max_files=max_files)

    results: list[ExcerptCheckResult] = []
    by_path: dict[str, ExcerptCheckResult] = {}
    for spec in specs:
        safe_file, err = validate_safe_target_file(target_root, spec.rel_path)
        if safe_file is None:
            is_missing = err == "missing_file"
            res = ExcerptCheckResult(
                rel_path=spec.rel_path,
                sed_spec=spec.sed_spec,
                modeled_line_ranges=spec.ranges,
                expected_sha256=spec.expected_sha256,
                observed_sha256=None,
                matched=False,
                missing_file=is_missing,
                rejected_path=not is_missing,
                error=err,
            )
        else:
            raw_bytes = safe_file.read_bytes()
            excerpt_bytes = extract_sed_excerpt_bytes(raw_bytes, spec.ranges)
            observed = hashlib.sha256(excerpt_bytes).hexdigest()
            matched = observed == spec.expected_sha256
            res = ExcerptCheckResult(
                rel_path=spec.rel_path,
                sed_spec=spec.sed_spec,
                modeled_line_ranges=spec.ranges,
                expected_sha256=spec.expected_sha256,
                observed_sha256=observed,
                matched=matched,
                missing_file=False,
                rejected_path=False,
                error=None if matched else "excerpt_digest_mismatch",
            )
        results.append(res)
        prev = by_path.get(spec.rel_path)
        if prev is None:
            by_path[spec.rel_path] = res
        else:
            merged_ranges = tuple(dict.fromkeys((*prev.modeled_line_ranges, *res.modeled_line_ranges)))
            both_matched = prev.matched and res.matched
            by_path[spec.rel_path] = ExcerptCheckResult(
                rel_path=spec.rel_path,
                sed_spec=f"{prev.sed_spec};{res.sed_spec}",
                modeled_line_ranges=merged_ranges,
                expected_sha256=res.expected_sha256,
                observed_sha256=res.observed_sha256 if res.observed_sha256 is not None else prev.observed_sha256,
                matched=both_matched,
                missing_file=prev.missing_file or res.missing_file,
                rejected_path=prev.rejected_path or res.rejected_path,
                error=prev.error or res.error,
            )

    matched_count = sum(1 for item in results if item.matched)
    missing_count = sum(1 for item in results if item.missing_file)
    mismatched_count = sum(1 for item in results if not item.matched and not item.missing_file)
    return ExcerptVerificationSummary(
        script_present=True,
        results=tuple(results),
        by_path=MappingProxyType(by_path),
        total=len(results),
        matched=matched_count,
        mismatched=mismatched_count,
        missing_files=missing_count,
        parse_errors=parse_errors,
    )
