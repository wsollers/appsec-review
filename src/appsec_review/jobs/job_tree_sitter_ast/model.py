from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
from itertools import accumulate
from pathlib import PurePosixPath
import re
from typing import Any, Iterable, Mapping

from appsec_review.retrieval.model import canonical_json
from appsec_review.jobs.delivery_scope import POLICY_IDENTITY, scope_fields, source_in_scope
from appsec_review.retrieval.source_resolution import IDENTITY as SOURCE_IDENTITY, source_native
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions


SUPPORTED_LANGUAGES = frozenset({
    "C", "C++", "C/C++", "Rust", "Go", "Java", "JavaScript", "TypeScript",
    "C#", "Python", "PHP", "Ruby", "TSX", "Kotlin", "PowerShell", "Shell",
})

VENDOR_DIRECTORY_SEGMENTS = frozenset({
    "third_party",
    "third-party",
    "thirdparty",
    "vendor",
    "vendors",
    "vendored",
    "node_modules",
    "bower_components",
    "external",
    "externals",
    "extern",
})
_VENDOR_DISPOSITIONS = frozenset({"vendored", "third_party"})


def is_vendor_source_path(path: str | None, *, disposition: str | None = None) -> bool:
    """Return True when ``path`` or ``disposition`` identifies third-party/vendor source code."""
    if isinstance(disposition, str) and disposition.lower() in _VENDOR_DISPOSITIONS:
        return True
    if not path:
        return False
    raw = str(path).replace("\\", "/")
    has_trailing_slash = raw.endswith("/")
    parts = [segment for segment in raw.split("/") if segment and segment != "."]
    if parts and parts[0].lower() == "@generated":
        parts = parts[2:] if len(parts) >= 3 else parts[1:]
    dir_segments = parts if has_trailing_slash else parts[:-1]
    return any(segment.lower() in VENDOR_DIRECTORY_SEGMENTS for segment in dir_segments)


@dataclass(frozen=True, slots=True)
class GrammarLock:
    language: str
    grammar: str
    repository: str
    revision: str
    license: str
    artifact: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Scope:
    scope_id: str
    project_id: str
    project_root: str
    translation_scope_id: str
    translation_root: str
    language: str
    files: tuple[Mapping[str, Any], ...]
    exclusions: tuple[Mapping[str, Any], ...] = ()


_MISSING = object()
EXCLUSION_REASONS = frozenset({"excluded_directory", "generated_file_excluded", "file_too_large",
                               "binary_source_file"})


@dataclass(frozen=True, slots=True)
class _ComponentEntry:
    rank: tuple[int, int]
    component_id: str
    raw_root: str


@dataclass(frozen=True, slots=True)
class _BuildUnitEntry:
    rank: tuple[int, int]
    build_unit_id: str
    raw_root: str
    has_explicit_root: bool


def _under(path: str, root: str) -> bool:
    return root in {"", "."} or path == root or path.startswith(root.rstrip("/") + "/")


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")[:40]
    return slug or "root"


def _index_components(
    components: tuple[Mapping[str, Any], ...],
) -> tuple[dict[str, _ComponentEntry], dict[str, _ComponentEntry], _ComponentEntry | None, _ComponentEntry]:
    fallback: _ComponentEntry | None = None
    root_entry: _ComponentEntry | None = None
    exact_map: dict[str, _ComponentEntry] = {}
    slash_map: dict[str, _ComponentEntry] = {}
    for idx, comp in enumerate(components):
        comp_id = str(comp.get("component_id", "component:0001"))
        raw_root = str(comp.get("root", "."))
        entry = _ComponentEntry((len(PurePosixPath(raw_root).parts), -idx), comp_id, raw_root)
        if fallback is None:
            fallback = entry
        if raw_root in {"", "."}:
            if root_entry is None or entry.rank > root_entry.rank:
                root_entry = entry
        else:
            if raw_root not in exact_map or entry.rank > exact_map[raw_root].rank:
                exact_map[raw_root] = entry
            stripped = raw_root.rstrip("/")
            if stripped not in slash_map or entry.rank > slash_map[stripped].rank:
                slash_map[stripped] = entry
    assert fallback is not None
    return exact_map, slash_map, root_entry, fallback


def _index_build_units(
    translations: tuple[Mapping[str, Any], ...],
) -> tuple[dict[str, _BuildUnitEntry], dict[str, tuple[_BuildUnitEntry, ...]], tuple[_BuildUnitEntry, ...]]:
    seen_roots: set[str] = set()
    root_entries: list[_BuildUnitEntry] = []
    exact_map: dict[str, _BuildUnitEntry] = {}
    slash_lists: dict[str, list[_BuildUnitEntry]] = {}
    for idx, unit in enumerate(translations):
        raw_val = unit.get("root", _MISSING)
        has_explicit = raw_val is not _MISSING
        raw_root = "." if raw_val is _MISSING else str(raw_val)
        if raw_root in seen_roots:
            continue
        seen_roots.add(raw_root)
        entry = _BuildUnitEntry(
            (len(PurePosixPath(raw_root).parts), -idx),
            str(unit.get("build_unit_id")),
            raw_root,
            has_explicit,
        )
        if raw_root in {"", "."}:
            root_entries.append(entry)
        else:
            exact_map[raw_root] = entry
            slash_lists.setdefault(raw_root.rstrip("/"), []).append(entry)
    return exact_map, {k: tuple(v) for k, v in slash_lists.items()}, tuple(root_entries)


def _index_exclusions(
    gaps: Iterable[Any],
) -> tuple[
    tuple[Mapping[str, Any], ...],
    dict[str, list[tuple[int, Mapping[str, Any]]]],
    dict[str, list[tuple[int, Mapping[str, Any]]]],
]:
    exclusions: list[Mapping[str, Any]] = []
    exact_map: dict[str, list[tuple[int, Mapping[str, Any]]]] = {}
    slash_map: dict[str, list[tuple[int, Mapping[str, Any]]]] = {}
    for item in gaps:
        if not isinstance(item, Mapping) or item.get("reason") not in EXCLUSION_REASONS:
            continue
        excl_idx = len(exclusions)
        exclusions.append(item)
        excl_path = str(item.get("path", ""))
        exact_map.setdefault(excl_path, []).append((excl_idx, item))
        pos = excl_path.rfind("/")
        while pos != -1:
            slash_map.setdefault(excl_path[:pos], []).append((excl_idx, item))
            pos = excl_path.rfind("/", 0, pos)
    return tuple(exclusions), exact_map, slash_map


def plan_scopes(catalog: Mapping[str, Any], *, max_files_per_scope: int = 128,
                max_source_bytes_per_scope: int = 16 * 1024 * 1024,
                dispositions: SourceDispositions | None = None,
                skip_vendor_files: bool = False) -> tuple[Scope, ...]:
    """Route only accepted inventory files into stable project/language source scopes.

    Within a scope the files are ordered first-party first (T-5016), then by path, so the container's
    per-scope node budget and the chunking are spent on first-party code before vendored, SDK,
    generated or test code; each file carries its ``disposition`` for the normalizer's counts.
    The parser container reads UTF-8, so a UTF-16 file is left out with a named reason.
    """
    if max_files_per_scope < 1 or max_source_bytes_per_scope < 1:
        raise ValueError("scope chunk bounds must be positive")
    classify = (dispositions or SourceDispositions()).classify
    files = tuple(item for item in catalog.get("files", ()) if isinstance(item, Mapping))
    components = tuple(item for item in catalog.get("components", ()) if isinstance(item, Mapping))
    if not components:
        components = ({"component_id": "component:0001", "root": "."},)
    translations = tuple(item for item in catalog.get("build_units", ()) if isinstance(item, Mapping))
    comp_exact, comp_slash, comp_root, comp_fallback = _index_components(components)
    unit_exact, unit_slash, unit_roots = _index_build_units(translations)
    buckets: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
    metadata: dict[tuple[str, str, str], tuple[str, str]] = {}
    for item in sorted(files, key=lambda value: str(value.get("path", ""))):
        path = str(item.get("path", ""))
        language = item.get("language")
        if not path or language is None or not source_in_scope(item):
            continue
        has_backing = bool(item.get("source_backing"))
        ownership_path = str(item.get("workspace_path", path)) if has_backing else path
        classified_disposition = classify(ownership_path)
        if skip_vendor_files and is_vendor_source_path(
            ownership_path,
            disposition=str(item.get("disposition") or classified_disposition),
        ):
            continue
        owner = comp_exact.get(ownership_path)
        pos = ownership_path.rfind("/")
        while pos != -1:
            candidate = comp_slash.get(ownership_path[:pos])
            if candidate is not None and (owner is None or candidate.rank > owner.rank):
                owner = candidate
            pos = ownership_path.rfind("/", 0, pos)
        if comp_root is not None and (owner is None or comp_root.rank > owner.rank):
            owner = comp_root
        if owner is None:
            owner = comp_fallback
        project_id = owner.component_id
        project_root = owner.raw_root
        if has_backing:
            translation_id = "generated:" + str(item["build_unit_id"])
            translation_root = str(item.get("build_root", project_root))
        else:
            best_unit: _BuildUnitEntry | None = None
            exact_unit = unit_exact.get(path)
            if exact_unit is not None and _under(exact_unit.raw_root, project_root):
                best_unit = exact_unit
            pos = path.rfind("/")
            while pos != -1:
                for unit_candidate in unit_slash.get(path[:pos], ()):
                    if (best_unit is None or unit_candidate.rank > best_unit.rank) and _under(
                        unit_candidate.raw_root, project_root
                    ):
                        best_unit = unit_candidate
                pos = path.rfind("/", 0, pos)
            for unit_candidate in unit_roots:
                if (best_unit is None or unit_candidate.rank > best_unit.rank) and _under(
                    unit_candidate.raw_root, project_root
                ):
                    best_unit = unit_candidate
            if best_unit is not None:
                translation_id = best_unit.build_unit_id
                translation_root = best_unit.raw_root if best_unit.has_explicit_root else project_root
            else:
                translation_id = f"source:{project_id}"
                translation_root = project_root
        routed_language = "TSX" if path.lower().endswith(".tsx") else str(language)
        key = (project_id, translation_id, routed_language)
        buckets.setdefault(key, []).append({**item, **scope_fields(item), "disposition": classified_disposition})
        metadata[key] = (project_root, translation_root)
    all_exclusions, excl_exact, excl_slash = _index_exclusions(catalog.get("gaps", ()))
    relevant_by_root: dict[str, tuple[Mapping[str, Any], ...]] = {}
    scopes = []
    for key in sorted(buckets):
        project_id, translation_id, language = key
        project_root, translation_root = metadata[key]
        relevant = relevant_by_root.get(translation_root)
        if relevant is None:
            if translation_root in {"", "."}:
                relevant = all_exclusions
            else:
                exact_hits = excl_exact.get(translation_root, ())
                slash_hits = excl_slash.get(translation_root.rstrip("/"), ())
                if not exact_hits and not slash_hits:
                    relevant = ()
                elif not exact_hits:
                    relevant = tuple(item for _, item in slash_hits)
                elif not slash_hits:
                    relevant = tuple(item for _, item in exact_hits)
                else:
                    merged = {idx: item for idx, item in exact_hits}
                    merged.update(slash_hits)
                    relevant = tuple(merged[idx] for idx in sorted(merged))
            relevant_by_root[translation_root] = relevant
        chunks: list[list[Mapping[str, Any]]] = []
        current: list[Mapping[str, Any]] = []
        current_bytes = 0
        left_out = []
        ordered = sorted(buckets[key], key=lambda item: (item["disposition"] != FIRST_PARTY, str(item["path"])))
        for item in ordered:
            size = int(item.get("size_bytes", 0))
            if size < 0:
                raise ValueError("source size must be nonnegative")
            if item.get("encoding") == "utf-16":
                left_out.append({"path": item["path"], "sha256": item["sha256"], "size_bytes": size,
                                 "reason": "utf_16_source_not_parsed"})
                continue
            if size > max_source_bytes_per_scope:
                left_out.append({"path": item["path"], "sha256": item["sha256"], "size_bytes": size,
                                 "reason": "scope_source_byte_limit", "limit_bytes": max_source_bytes_per_scope})
                continue
            if current and (len(current) >= max_files_per_scope or
                            current_bytes + size > max_source_bytes_per_scope):
                chunks.append(current)
                current, current_bytes = [], 0
            current.append(item)
            current_bytes += size
        if current:
            chunks.append(current)
        if left_out:
            relevant = (*relevant, *left_out)
            if not chunks:
                chunks.append([])
        for chunk_index, chunk in enumerate(chunks):
            scopes.append(Scope(
                _scope_id(project_id, translation_id, language, translation_root, chunk_index, chunk),
                project_id, project_root, translation_id, translation_root, language,
                tuple(chunk), relevant,
            ))
    return tuple(scopes)


def _scope_id(project_id: str, translation_id: str, language: str, translation_root: str,
              chunk: int | str, files: Iterable[Mapping[str, Any]]) -> str:
    native = {"policy": POLICY_IDENTITY, "source_resolution": SOURCE_IDENTITY,
              "project": project_id, "translation": translation_id, "language": language,
              "root": translation_root, "chunk": chunk,
              "files": [{"path": item["path"], "sha256": item["sha256"],
                         **scope_fields(item), **source_native(item)} for item in files]}
    digest = hashlib.sha256(canonical_json(native)).hexdigest()[:20]
    return f"{_slug(project_id)}-{_slug(translation_id)}-{_slug(language)}-{digest}"


def split_scope(scope: Scope) -> tuple[Scope, Scope]:
    """Cut a scope of two or more files where its source bytes are closest to half, keeping order."""
    if len(scope.files) < 2:
        raise ValueError("a source scope of one file cannot be split")
    running = list(accumulate(int(item.get("size_bytes", 0)) for item in scope.files))
    cut = min(range(1, len(scope.files)), key=lambda count: abs(2 * running[count - 1] - running[-1]))

    def part(index: int, files: tuple[Mapping[str, Any], ...]) -> Scope:
        return replace(scope, files=files, scope_id=_scope_id(
            scope.project_id, scope.translation_scope_id, scope.language, scope.translation_root,
            f"{scope.scope_id}/{index}", files))

    return part(0, scope.files[:cut]), part(1, scope.files[cut:])


def _unavailable_reason(scope: Scope) -> str:
    if scope.files:
        return "grammar unavailable"
    if any(item.get("reason") == "utf_16_source_not_parsed" for item in scope.exclusions):
        return "every file of the source scope is UTF-16 or exceeds the byte limit"
    return "source scope byte limit excludes every file"


def partition_scopes(scopes: Iterable[Scope], locks: Mapping[str, GrammarLock]) -> tuple[tuple[Scope, ...], tuple[Mapping[str, Any], ...]]:
    runnable, gaps = [], []
    for scope in scopes:
        if not scope.files or scope.language not in SUPPORTED_LANGUAGES or scope.language not in locks:
            gaps.append({"scope_id": scope.scope_id, "language": scope.language,
                         "terminal_status": "UNAVAILABLE",
                         "reason": _unavailable_reason(scope),
                         "gaps": [f"{item.get('path')}: {item.get('reason')}"
                                  for item in scope.exclusions]})
        else:
            runnable.append(scope)
    return tuple(runnable), tuple(gaps)


def scope_fingerprint(*, target_snapshot: str, scope: Scope, grammar: GrammarLock,
                      image_id: str, normalizer_schema: str, limits: Mapping[str, int],
                      cfg_builder: Mapping[str, str | int] | None = None) -> str:
    from appsec_review.retrieval.syntax_contract import SCHEMA as PROJECTION_SCHEMA
    from .cfg import cfg_builder_identity
    return hashlib.sha256(canonical_json({
        "schema": "appsec-review/tree-sitter-scope-fingerprint/1",
        "syntax_projection": PROJECTION_SCHEMA,
        "cfg_builder": dict(cfg_builder if cfg_builder is not None else cfg_builder_identity()),
        "target_snapshot": target_snapshot,
        "delivery_policy": POLICY_IDENTITY,
        "source_resolution": SOURCE_IDENTITY,
        "scope": {"scope_id": scope.scope_id, "project_id": scope.project_id,
                  "project_root": scope.project_root, "translation_scope_id": scope.translation_scope_id,
                  "translation_root": scope.translation_root, "language": scope.language,
                  "files": [{"path": item["path"], "sha256": item["sha256"],
                             **scope_fields(item), **source_native(item)} for item in scope.files],
                  "exclusions": list(scope.exclusions)},
        "grammar": grammar.__dict__ if hasattr(grammar, "__dict__") else {
            field: getattr(grammar, field) for field in grammar.__slots__
        },
        "image_id": image_id, "normalizer_schema": normalizer_schema, "limits": dict(limits),
    })).hexdigest()
