"""Opt-in pre-stage binary discovery and Ghidra decompilation helper for target reviews."""

from __future__ import annotations

import os
from pathlib import Path
import re
import struct
from typing import TYPE_CHECKING, Any

from appsec_review.config.binary_decompilation import BinaryRequest
from appsec_review.container_runtime.executor import Runner
from appsec_review.storage import file_sha256

from .publication import PublicationError
from .runner import DecompilationError, decompile_binary

if TYPE_CHECKING:
    from appsec_review.config.loader import AppConfig


PRESTAGE_SCHEMA = "appsec-review/binary-decompilation-prestage/1"
DEFAULT_MAX_DISCOVERED_BINARIES = 16
DEFAULT_MAX_SCAN_FILES = 10_000
_SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    ".pytest_cache", ".mypy_cache", "runs",
})
_PE_EXTENSIONS = frozenset({".exe", ".dll", ".sys", ".ocx", ".efi", ".pyd"})
_MACHO_MAGICS = frozenset({
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
})
_FAT_MACHO_MAGICS = frozenset({b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"})
_SLUG_INVALID = re.compile(r"[^a-z0-9._-]+")


def _detect_native_binary_format(path: Path) -> str | None:
    """Detect ELF, PE, or Mach-O native binary header without executing target bytes."""
    try:
        with path.open("rb") as handle:
            header = handle.read(64)
            if len(header) < 4:
                return None
            magic = header[:4]
            if magic == b"\x7fELF":
                return "elf"
            if magic in _MACHO_MAGICS:
                return "macho"
            if magic in _FAT_MACHO_MAGICS and path.suffix.lower() != ".class":
                if len(header) >= 8:
                    count = (
                        struct.unpack(">I", header[4:8])[0]
                        if magic == b"\xca\xfe\xba\xbe"
                        else struct.unpack("<I", header[4:8])[0]
                    )
                    if 1 <= count <= 32:
                        return "macho"
            if header[:2] == b"MZ":
                if len(header) >= 64:
                    pe_offset = struct.unpack("<I", header[0x3C:0x40])[0]
                    if 0 < pe_offset <= 16 * 1024 * 1024:
                        handle.seek(pe_offset)
                        if handle.read(4) == b"PE\x00\x00":
                            return "pe"
                if path.suffix.lower() in _PE_EXTENSIONS:
                    return "pe"
    except OSError:
        return None
    return None


def _derived_binary_id(rel_posix: str, sha256: str) -> str:
    stem = _SLUG_INVALID.sub("-", rel_posix.lower()).strip("._-")
    if not stem or not stem[0].isalnum():
        stem = f"bin-{stem}".strip("._-")
    prefix = stem[:46].rstrip("._-") or "bin"
    return f"{prefix}-{sha256[:16]}"


def _scan_target_binaries(
    target_root: Path,
    *,
    max_binary_bytes: int,
    max_discovered_binaries: int,
    max_scan_files: int,
    exclude_paths: set[Path],
    exclude_shas: set[str],
) -> tuple[list[dict[str, Any]], list[str]]:
    discovered: list[dict[str, Any]] = []
    gaps: list[str] = []
    if not target_root.exists() or target_root.is_symlink() or not target_root.is_dir():
        return discovered, gaps

    root = target_root.resolve()
    scanned_files = 0
    candidate_paths: list[tuple[str, Path]] = []

    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda item: item.name)
        except OSError:
            continue
        subdirs: list[Path] = []
        for entry in entries:
            if entry.is_symlink():
                continue
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in _SKIP_DIRS:
                        subdirs.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    scanned_files += 1
                    if scanned_files > max_scan_files:
                        gaps.append(
                            f"binary_discovery_scan_truncated: scanned {max_scan_files} files under target_root"
                        )
                        subdirs.clear()
                        stack.clear()
                        break
                    full = Path(entry.path).resolve()
                    if root in full.parents:
                        candidate_paths.append((full.relative_to(root).as_posix(), full))
            except OSError:
                continue
        for subdir in reversed(subdirs):
            stack.append(subdir)

    candidate_paths.sort(key=lambda pair: pair[0])
    for rel_posix, full in candidate_paths:
        if full in exclude_paths:
            continue
        try:
            size = full.stat().st_size
        except OSError:
            continue
        if size <= 0:
            continue
        fmt = _detect_native_binary_format(full)
        if fmt is None:
            continue
        if size > max_binary_bytes:
            gaps.append(f"binary_discovery_oversized: {rel_posix} ({size} bytes exceeds {max_binary_bytes})")
            continue
        try:
            sha = file_sha256(full)
        except OSError:
            continue
        if sha in exclude_shas:
            continue
        if len(discovered) >= max_discovered_binaries:
            gaps.append(
                f"binary_discovery_truncated: discovered more than {max_discovered_binaries} native binaries"
            )
            break
        discovered.append({
            "path": rel_posix,
            "resolved_path": full,
            "sha256": sha,
            "size_bytes": size,
            "format": fmt,
        })
    return discovered, gaps


def prestage_binaries_for_target(
    config: AppConfig,
    target_root: Path,
    *,
    force: bool = False,
    runner: Any = None,
    auto_discover: bool = False,
    authorization: str | None = None,
    max_discovered_binaries: int = DEFAULT_MAX_DISCOVERED_BINARIES,
    max_scan_files: int = DEFAULT_MAX_SCAN_FILES,
) -> dict[str, Any]:
    """Pre-stage configured (or opt-in discovered) native binaries via ``decompile_binary``."""
    if max_discovered_binaries < 1 or max_scan_files < 1:
        raise ValueError("prestage discovery bounds must be positive integers")

    settings = config.binary_decompilation
    repository_root = Path(config.runtime.repository_root).resolve()
    data_dir = Path(config.runtime.data_dir).resolve()
    resolved_target = Path(target_root)

    decompiled: list[dict[str, Any]] = []
    verified: list[dict[str, Any]] = []
    discovered_unconfigured: list[dict[str, Any]] = []
    gaps: list[str] = []
    failed_required = False
    failed_count = 0

    configured_paths: set[Path] = set()
    configured_shas: set[str] = set()
    requests_to_run: list[BinaryRequest] = list(settings.binaries)
    for req in requests_to_run:
        configured_shas.add(req.sha256)
        try:
            if not req.path.is_symlink() and req.path.exists():
                configured_paths.add(req.path.resolve())
        except OSError:
            pass

    discovered, scan_gaps = _scan_target_binaries(
        resolved_target,
        max_binary_bytes=settings.max_binary_bytes,
        max_discovered_binaries=max_discovered_binaries,
        max_scan_files=max_scan_files,
        exclude_paths=configured_paths,
        exclude_shas=configured_shas,
    )
    gaps.extend(scan_gaps)

    if not requests_to_run and auto_discover and discovered:
        auth_text = (
            authorization.strip()
            if isinstance(authorization, str) and authorization.strip()
            else "operator opt-in prestage_binaries_for_target auto-discovery"
        )
        for item in discovered:
            requests_to_run.append(
                BinaryRequest(
                    binary_id=_derived_binary_id(item["path"], item["sha256"]),
                    path=item["resolved_path"],
                    sha256=item["sha256"],
                    authorization=auth_text,
                    required=False,
                )
            )
    else:
        for item in discovered:
            public_item = {
                "path": item["path"],
                "sha256": item["sha256"],
                "size_bytes": item["size_bytes"],
                "format": item["format"],
            }
            discovered_unconfigured.append(public_item)
            gaps.append(
                f"unconfigured_binary_discovered: {item['path']} ({item['format']}, sha256={item['sha256'][:16]})"
            )

    for request in requests_to_run:
        try:
            summary = decompile_binary(
                repository_root=repository_root,
                data_dir=data_dir,
                settings=settings,
                request=request,
                runner=runner,
                force=force,
            )
        except (DecompilationError, PublicationError, ValueError, RuntimeError, OSError) as exc:
            failed_count += 1
            if request.required:
                failed_required = True
            err_status = getattr(exc, "status", "REFUSED")
            gaps.append(f"{request.binary_id}: {err_status}: {exc}")
            continue

        pub_gaps = summary.get("gaps") or {}
        if isinstance(pub_gaps, dict) and pub_gaps:
            for gap_kind, count in sorted(pub_gaps.items()):
                gaps.append(f"{request.binary_id}: publication_gap:{gap_kind}={count}")
        entry_record = {
            "binary_id": summary["binary_id"],
            "binary_sha256": summary["binary_sha256"],
            "identity": summary["identity"],
            "manifest_sha256": summary["manifest_sha256"],
            "path": summary["path"],
            "reused": bool(summary["reused"]),
            "coverage": summary["coverage"],
            "gaps": summary["gaps"],
        }
        if summary["reused"]:
            verified.append(entry_record)
        else:
            decompiled.append(entry_record)

    deduped_gaps = list(dict.fromkeys(gaps))
    if failed_required or (failed_count > 0 and not decompiled and not verified):
        status = "FAILED"
    elif not requests_to_run and not discovered_unconfigured and not deduped_gaps:
        status = "NOT_APPLICABLE"
    elif deduped_gaps:
        status = "COMPLETED_WITH_GAPS"
    else:
        status = "SUCCEEDED"

    return {
        "schema": PRESTAGE_SCHEMA,
        "status": status,
        "decompiled": decompiled,
        "verified": verified,
        "discovered_unconfigured": discovered_unconfigured,
        "gaps": deduped_gaps,
    }
