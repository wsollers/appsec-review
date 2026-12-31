"""First-party DWARF/PDB record filtering and duplicate build-artifact deduplication."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
import hashlib
import json
import posixpath
from pathlib import PurePosixPath
import re
from typing import Any

from appsec_review.debug_symbols.contract import Extraction, RecordKind, SymbolRecord
from appsec_review.path_globs import matches as glob_matches

SYSTEM_SOURCE_ROOTS: tuple[str, ...] = (
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/install",
    "/opt/llvm",
    "/opt/rh",
    "/nix/store",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app",
)

_WINDOWS_SYSTEM_PREFIXES: tuple[str, ...] = (
    "c:/program files/",
    "c:/program files (x86)/",
    "c:/windows/",
)

_SYSTEM_SUBPATHS: tuple[str, ...] = (
    "/include/c++/",
    "/usr/include/",
    "/lib/clang/",
    "/lib/gcc/",
    "/vc/tools/msvc/",
    "/windows kits/",
)

# Rust records its own standard library under the toolchain's build directory: ``/rustc/<commit>/library``
# for upstream releases, ``/build/rustc-<package>/[rustc-<version>/]library`` for distribution packages.
_RUST_STANDARD_LIBRARY = re.compile(
    r"/(?:rustc/[0-9a-f]{7,64}|build/rustc-[^/]+(?:/rustc-[^/]+)?)/library/")

THIRD_PARTY_SEGMENTS: frozenset[str] = frozenset({
    "third_party",
    "third-party",
    "3rdparty",
    "vendor",
    "external",
})

_STDLIB_QUALIFIED_PREFIXES: tuple[str, ...] = (
    "std::",
    "__gnu_cxx::",
    "__cxxabiv1::",
    "__gnu_debug::",
    "__pstl::",
    "__builtin_",
    "__clang_",
    "__asan_",
    "__ubsan_",
    "__tsan_",
    "__msan_",
    "__sanitizer_",
)

_STDLIB_MANGLED_PREFIXES: tuple[str, ...] = (
    "_ZSt",
    "_ZNSt",
    "_ZNKSt",
    "_ZNVSt",
    "_ZTVSt",
    "_ZTISt",
    "_ZTSSt",
    "_ZTTSt",
    "_ZTCSt",
    "_ZGRSt",
    "_ZN9__gnu_cxx",
    "_ZNK9__gnu_cxx",
    "_ZN10__cxxabiv1",
    "_ZNK10__cxxabiv1",
)

_TYPE_DECORATOR_PREFIX_RE = re.compile(
    r"^(?:(?:const|volatile|restrict|struct|class|union|enum|typename)\s+)+"
)
_TYPE_DECORATOR_SUFFIX_RE = re.compile(r"(?:\s*(?:\*+|&+|\[\d*\]|\bconst\b|\bvolatile\b|\brestrict\b))+\s*$")


def is_system_or_builtin_path(path: str | None) -> bool:
    """Return True when ``path`` names a system header, toolchain library, or compiler builtin."""
    if not isinstance(path, str):
        return False
    stripped = path.strip()
    if not stripped:
        return False
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    if stripped.startswith("/") and not stripped.startswith("//") and "\\" not in stripped:
        normalized = posixpath.normpath(stripped)
        if any(normalized == root or normalized.startswith(root + "/") for root in SYSTEM_SOURCE_ROOTS):
            return True
        if _RUST_STANDARD_LIBRARY.match(normalized):
            return True
    slashed = stripped.replace("\\", "/")
    norm_slash = posixpath.normpath(slashed)
    low = norm_slash.lower()
    if any(low.startswith(prefix) for prefix in _WINDOWS_SYSTEM_PREFIXES):
        return True
    padded = "/" + low.lstrip("/")
    if any(sub in padded for sub in _SYSTEM_SUBPATHS):
        return True
    return False


def is_third_party_path(path: str | None, extra_vendored_globs: Sequence[str] = ()) -> bool:
    """Return True when ``path`` resides under a vendored third-party directory."""
    if not isinstance(path, str):
        return False
    stripped = path.strip()
    if not stripped or (stripped.startswith("<") and stripped.endswith(">")):
        return False
    slashed = stripped.replace("\\", "/")
    if not re.match(r"^[A-Za-z]:", slashed):
        slashed = posixpath.normpath(slashed)
    parts = [seg for seg in slashed.split("/") if seg and seg not in {".", ".."}]
    # Check directory segments (exclude the final filename itself).
    dir_segments = parts[:-1] if len(parts) > 1 else parts
    if any(seg.lower() in THIRD_PARTY_SEGMENTS for seg in dir_segments):
        return True
    if extra_vendored_globs:
        rel = "/".join(parts)
        if rel.startswith("workspace/"):
            rel = rel[len("workspace/"):]
        if rel and any(glob_matches(rel, pattern) for pattern in extra_vendored_globs):
            return True
    return False


def strip_type_decorators(text: str) -> str:
    cur = text.strip()
    if not cur:
        return ""
    cur = _TYPE_DECORATOR_PREFIX_RE.sub("", cur)
    cur = _TYPE_DECORATOR_SUFFIX_RE.sub("", cur)
    cur = _TYPE_DECORATOR_PREFIX_RE.sub("", cur.strip())
    return cur.strip()


def is_stdlib_or_compiler_symbol(
    name: str,
    *,
    linkage_name: str = "",
    qualified_name: str = "",
    extra_types: Sequence[str] = (),
) -> bool:
    """Return True when symbol/type naming identifies C++ stdlib or compiler-synthesized internals."""
    for candidate in (qualified_name, name):
        if not isinstance(candidate, str) or not candidate:
            continue
        raw = candidate.strip()
        cleaned = strip_type_decorators(raw)
        for probe in (raw, cleaned):
            if probe and any(probe.startswith(prefix) for prefix in _STDLIB_QUALIFIED_PREFIXES):
                return True
        if any(raw.startswith(prefix) for prefix in _STDLIB_MANGLED_PREFIXES):
            return True
    if isinstance(linkage_name, str) and linkage_name:
        lnk = linkage_name.strip()
        if any(lnk.startswith(prefix) for prefix in _STDLIB_MANGLED_PREFIXES):
            return True
        if any(lnk.startswith(prefix) for prefix in ("__builtin_", "__clang_", "__asan_", "__ubsan_")):
            return True
    for extra in extra_types:
        if not isinstance(extra, str) or not extra:
            continue
        cleaned_extra = strip_type_decorators(extra)
        if cleaned_extra and any(cleaned_extra.startswith(prefix) for prefix in _STDLIB_QUALIFIED_PREFIXES):
            return True
    return False


def _record_extra_types(data: Mapping[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    elem = data.get("element_type")
    if isinstance(elem, str) and elem:
        out.append(elem)
    wrapped = data.get("target_type")
    if isinstance(wrapped, str) and wrapped:
        out.append(wrapped)
    return tuple(out)


def classify_symbol_record_filter(
    record: SymbolRecord,
    *,
    bound_path: str | None = None,
    has_bound_source: bool = False,
    extra_vendored_globs: Sequence[str] = (),
) -> str | None:
    """Return ``'system'``, ``'third_party'``, or ``None`` (keep)."""
    if record.kind is RecordKind.COMPILATION_UNIT:
        return None
    data = record.data if isinstance(record.data, Mapping) else {}
    if record.kind is RecordKind.INLINE_FRAME:
        if data.get("inlinee_is_system") is True:
            return "system"
        if data.get("inlinee_is_third_party") is True:
            return "third_party"

    if has_bound_source and isinstance(bound_path, str) and bound_path:
        if is_system_or_builtin_path(bound_path):
            return "system"
        if is_third_party_path(bound_path, extra_vendored_globs):
            return "third_party"
        return None

    src_path = record.source.path if record.source is not None else None
    if isinstance(src_path, str) and src_path:
        if is_system_or_builtin_path(src_path):
            return "system"
        if is_third_party_path(src_path, extra_vendored_globs):
            return "third_party"

    # Unlocated record (did not bind to an accepted target source file): filter stdlib / builtin DIEs.
    qname = str(data.get("qualified_name") or "")
    lname = str(data.get("linkage_name") or "")
    if is_stdlib_or_compiler_symbol(
        record.name,
        linkage_name=lname,
        qualified_name=qname,
        extra_types=_record_extra_types(data),
    ):
        return "system"
    return None


class DuplicateRecordKeys(ValueError):
    """Two records of one extraction claim the same position in the debug file."""


def filter_extraction_records(
    extraction: Extraction,
    *,
    source_resolver: Callable[[SymbolRecord, Mapping[str, SymbolRecord]], tuple[Mapping[str, Any] | None, str | None]] | None = None,
    extra_vendored_globs: Sequence[str] = (),
) -> tuple[Extraction, dict[str, Mapping[str, Any] | None], list[str], int, int]:
    """Filter non-first-party records before SQLite shard insertion and annotate CU counts.

    Returns ``(filtered_extraction, source_bindings_by_key, preserved_source_gaps,
    filtered_system_records, filtered_third_party_records)``.
    """
    records_by_key: dict[str, SymbolRecord] = {}
    for record in extraction.records:
        if record.key in records_by_key:
            raise DuplicateRecordKeys("duplicate native debug-symbol record key")
        records_by_key[record.key] = record

    def enclosing_cu_key(rec: SymbolRecord) -> str | None:
        if rec.kind is RecordKind.COMPILATION_UNIT:
            return rec.key
        seen = {rec.key}
        cur_key = rec.parent_key
        while cur_key is not None and cur_key not in seen:
            seen.add(cur_key)
            parent = records_by_key.get(cur_key)
            if parent is None:
                return None
            if parent.kind is RecordKind.COMPILATION_UNIT:
                return parent.key
            cur_key = parent.parent_key
        return None

    bindings: dict[str, Mapping[str, Any] | None] = {}
    preserved_gaps: list[str] = []
    cu_system_counts: dict[str, int] = {}
    cu_third_party_counts: dict[str, int] = {}
    total_system = 0
    total_third_party = 0
    kept_keys: set[str] = set()
    decisions: dict[str, str | None] = {}

    for record in extraction.records:
        if record.kind is RecordKind.COMPILATION_UNIT:
            binding, gap = (
                source_resolver(record, records_by_key)
                if source_resolver is not None and record.source is not None
                else (None, None)
            )
            bindings[record.key] = binding
            if gap:
                preserved_gaps.append(gap)
            decisions[record.key] = None
            kept_keys.add(record.key)
            continue

        # Fast path: obvious system or third-party recorded path needs no source byte read.
        src_path = record.source.path if record.source is not None else None
        pre_reason: str | None = None
        data = record.data if isinstance(record.data, Mapping) else {}
        if record.kind is RecordKind.INLINE_FRAME:
            if data.get("inlinee_is_system") is True:
                pre_reason = "system"
            elif data.get("inlinee_is_third_party") is True:
                pre_reason = "third_party"
        if pre_reason is None and isinstance(src_path, str) and src_path:
            if is_system_or_builtin_path(src_path):
                pre_reason = "system"
            elif is_third_party_path(src_path, extra_vendored_globs):
                pre_reason = "third_party"

        if pre_reason is not None:
            reason = pre_reason
            binding = None
            gap = None
        else:
            binding, gap = (
                source_resolver(record, records_by_key)
                if source_resolver is not None and record.source is not None
                else (None, None)
            )
            bound_path = str(binding.get("path") or "") if isinstance(binding, Mapping) else None
            reason = classify_symbol_record_filter(
                record,
                bound_path=bound_path,
                has_bound_source=binding is not None,
                extra_vendored_globs=extra_vendored_globs,
            )

        if reason == "system":
            total_system += 1
            cu_key = enclosing_cu_key(record)
            if cu_key is not None:
                cu_system_counts[cu_key] = cu_system_counts.get(cu_key, 0) + 1
            decisions[record.key] = "system"
            continue
        if reason == "third_party":
            total_third_party += 1
            cu_key = enclosing_cu_key(record)
            if cu_key is not None:
                cu_third_party_counts[cu_key] = cu_third_party_counts.get(cu_key, 0) + 1
            decisions[record.key] = "third_party"
            continue

        bindings[record.key] = binding
        if gap:
            preserved_gaps.append(gap)
        decisions[record.key] = None
        kept_keys.add(record.key)

    def surviving_parent_key(parent_key: str | None) -> str | None:
        if parent_key is None or parent_key in kept_keys:
            return parent_key
        if parent_key not in records_by_key:
            # Preserve genuine missing-parent keys so existing integrity/gap checks still fire.
            return parent_key
        seen = {parent_key}
        cur = records_by_key[parent_key].parent_key
        while cur is not None and cur not in seen:
            if cur in kept_keys or cur not in records_by_key:
                return cur
            seen.add(cur)
            cur = records_by_key[cur].parent_key
        return None

    filtered_records: list[SymbolRecord] = []
    for record in extraction.records:
        if decisions.get(record.key) is not None:
            continue
        if record.kind is RecordKind.COMPILATION_UNIT:
            existing_data = dict(record.data) if isinstance(record.data, Mapping) else {}
            base_sys = int(existing_data.get("filtered_system_records", 0) or 0)
            base_tp = int(existing_data.get("filtered_third_party_records", 0) or 0)
            existing_data["filtered_system_records"] = base_sys + cu_system_counts.get(record.key, 0)
            existing_data["filtered_third_party_records"] = base_tp + cu_third_party_counts.get(record.key, 0)
            filtered_records.append(replace(record, data=existing_data))
            continue
        new_parent = surviving_parent_key(record.parent_key)
        if new_parent != record.parent_key:
            filtered_records.append(replace(record, parent_key=new_parent))
        else:
            filtered_records.append(record)

    return (
        Extraction(tuple(filtered_records), extraction.gaps, extraction.producer),
        bindings,
        preserved_gaps,
        total_system,
        total_third_party,
    )


def artifact_basename(artifact: Mapping[str, Any]) -> str:
    """Normalized basename of a build/catalog artifact for duplicate build-tree comparison."""
    ref = artifact.get("reference")
    if isinstance(ref, Mapping):
        for key in ("workspace_path", "target_relative_path", "path", "name"):
            val = ref.get(key)
            if isinstance(val, str) and val.strip():
                name = PurePosixPath(val.replace("\\", "/")).name.lower()
                return name[:-4] if name.endswith(".exe") else name
    return ""


def extraction_symbol_fingerprint(
    extraction: Extraction,
    *,
    artifact_class: str,
    basename: str,
    bindings: Mapping[str, Mapping[str, Any] | None] | None = None,
) -> str | None:
    """Compute a deterministic fingerprint of first-party symbols/layouts for deduplication.

    Returns ``None`` when no non-CU records remain so empty/stripped binaries never collide.
    """
    if not basename:
        return None
    semantic_items: list[Any] = []
    source_files: set[str] = set()
    for record in extraction.records:
        if record.kind is RecordKind.COMPILATION_UNIT:
            continue
        binding = bindings.get(record.key) if bindings is not None else None
        src_key = ""
        if isinstance(binding, Mapping) and isinstance(binding.get("path"), str) and binding["path"]:
            src_key = PurePosixPath(binding["path"].replace("\\", "/")).name
            source_files.add(src_key)
        elif record.source is not None and record.source.path:
            src_key = PurePosixPath(record.source.path.replace("\\", "/")).name
            if src_key:
                source_files.add(src_key)
        line = record.source.line if record.source is not None else 0
        data = record.data if isinstance(record.data, Mapping) else {}
        if record.kind is RecordKind.SYMBOL:
            semantic_items.append((
                "S",
                record.name,
                str(data.get("qualified_name") or ""),
                str(data.get("linkage_name") or ""),
                src_key,
                line,
            ))
        elif record.kind is RecordKind.TYPE_LAYOUT:
            members = data.get("members") if isinstance(data.get("members"), (list, tuple)) else ()
            member_sig = [
                (str(m.get("name") or ""), m.get("offset"), str(m.get("type") or ""))
                for m in members[:32]
                if isinstance(m, Mapping)
            ]
            semantic_items.append((
                "T",
                record.name,
                str(data.get("qualified_name") or ""),
                str(data.get("type_kind") or ""),
                data.get("byte_size"),
                src_key,
                line,
                member_sig,
            ))
        elif record.kind is RecordKind.INLINE_FRAME:
            semantic_items.append((
                "I",
                record.name,
                str(data.get("qualified_name") or ""),
                src_key,
                line,
            ))
        elif record.kind is RecordKind.SOURCE_RANGE:
            semantic_items.append(("R", src_key, line))

    if not semantic_items:
        return None
    semantic_items.sort(key=lambda item: json.dumps(item, separators=(",", ":"), ensure_ascii=True))
    payload = {
        "schema": "appsec-review/dwarf-symbol-fingerprint/1",
        "artifact_class": artifact_class,
        "basename": basename,
        "sources": sorted(source_files),
        "items": semantic_items,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()
